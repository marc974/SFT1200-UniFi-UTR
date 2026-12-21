-- Opal GL-SFT1200 UniFi inform runner (ephemeral /tmp OR permanent procd daemon).
-- Stock OpenWrt 18.06 Lua 5.1.5 (socket, bit, cjson, iwinfo). Zero extra packages.
-- Supports automatic Direct-LAN <-> WireGuard (wgclient1 table 1001) failover.
-- Never modifies UCI, network, wireless, firewall, or accounts.
local socket = require("socket")
local cjson = require("cjson")

local dir = (arg[0] and arg[0]:match("^(.*)/[^/]+$")) or "."
local crypto = dofile(dir .. "/crypto_pure.lua")
local agent_mod = dofile(dir .. "/agent.lua")
local inflate = dofile(dir .. "/inflate.lua")
local opal = dofile(dir .. "/opal.lua")
local travel_loader = loadfile(dir .. "/travel.lua")
local travel = travel_loader and travel_loader()
local state_store = dofile(dir .. "/state_store.lua")
local wifi_collect = dofile(dir .. "/wifi_collect.lua")
local port_collect = dofile(dir .. "/port_collect.lua")
local wifi_sync = dofile(dir .. "/wifi_sync.lua")
local port_sync = dofile(dir .. "/port_sync.lua")

local profile = "U7IW"
local max_ticks = 1
local daemon = false
local no_adopt = false
local use_uci = false
local state_path = nil
local status_path = "/tmp/opal-unifi-status.json"
local controller_ip = "10.0.0.1"
local controller_port = 8080
local hostname = "Opal-UTR"
local transport_mode = "auto" -- auto | wg | lan
local wg_iface = "wgclient1"
local uci_wlan_id = nil
local wifi_sync_enabled = false

local function read_file(path)
    local f = io.open(path, "r")
    if not f then return "" end
    local d = f:read("*a") or ""
    f:close()
    return d
end

local function run_cmd(cmd)
    local f = io.popen(cmd, "r")
    if not f then return "" end
    local d = f:read("*a") or ""
    f:close()
    return d
end

local function uci_get(key)
    local v = run_cmd("uci -q get " .. key):match("^%s*(.-)%s*$")
    return (v and v ~= "") and v or nil
end

local i = 1
while i <= #arg do
    local a = arg[i]
    if a == "--uci" then
        use_uci = true; i = i + 1
    elseif a == "--daemon" then
        daemon = true; max_ticks = nil; i = i + 1
    elseif a == "--profile" and arg[i + 1] then
        profile = arg[i + 1]; i = i + 2
    elseif a == "--once" then
        daemon = false; max_ticks = 1; i = i + 1
    elseif a == "--ticks" and arg[i + 1] then
        daemon = false; max_ticks = assert(tonumber(arg[i + 1]), "invalid --ticks"); i = i + 2
    elseif a == "--no-adopt" then
        no_adopt = true; i = i + 1
    elseif a == "--state" and arg[i + 1] then
        state_path = arg[i + 1]; i = i + 2
    elseif a == "--controller" and arg[i + 1] then
        controller_ip = arg[i + 1]; i = i + 2
    elseif a == "--port" and arg[i + 1] then
        controller_port = assert(tonumber(arg[i + 1]), "invalid --port"); i = i + 2
    elseif a == "--hostname" and arg[i + 1] then
        hostname = arg[i + 1]; i = i + 2
    elseif a == "--transport" and arg[i + 1] then
        transport_mode = arg[i + 1]; i = i + 2
    elseif a == "--wg" and arg[i + 1] then
        wg_iface = arg[i + 1]; i = i + 2
    else
        error("unknown arg: " .. tostring(a))
    end
end

if use_uci then
    if uci_get("opal_unifi.main.enabled") == "0" then
        print("DISABLED_BY_UCI")
        os.exit(0)
    end
    profile = uci_get("opal_unifi.main.profile") or profile
    controller_ip = uci_get("opal_unifi.main.controller_ip") or controller_ip
    controller_port = tonumber(uci_get("opal_unifi.main.controller_port")) or controller_port
    hostname = uci_get("opal_unifi.main.hostname") or hostname
    transport_mode = uci_get("opal_unifi.main.transport_mode") or transport_mode
    wg_iface = uci_get("opal_unifi.main.wg_iface") or wg_iface
    uci_wlan_id = uci_get("opal_unifi.main.wlan_id")
    wifi_sync_enabled = (uci_get("opal_unifi.main.wifi_sync") == "1")
    state_path = uci_get("opal_unifi.main.state_file") or "/etc/opal-unifi/state.json"
end

local function log_line(msg)
    io.stdout:write(msg .. "\n")
    io.stdout:flush()
end

local function get_wg_info()
    if not wg_iface or not wg_iface:match("^[%w_%-]+$") then return nil, nil end
    local addr = run_cmd("ip -4 addr show dev " .. wg_iface .. " 2>/dev/null")
    local wg_ip = addr:match("inet (%d+%.%d+%.%d+%.%d+)")
    if not wg_ip then return nil, nil end
    local hs = run_cmd("wg show " .. wg_iface .. " latest-handshakes 2>/dev/null")
    local ts = tonumber(hs:match("%s(%d+)%s*$"))
    local age = (ts and ts > 0) and math.max(0, os.time() - ts) or nil
    return wg_ip, age
end

-- Choose best source IP and route:
-- - In "wg" mode: always use WireGuard interface IP (hits GL.iNet policy table 1001).
-- - In "lan" mode: always use direct main routing table.
-- - In "auto" mode: use direct link route if controller is on local WAN subnet (no "via"),
--   otherwise automatically use WireGuard tunnel (hotel/remote WAN -> UCG-Max!).
local function select_route(force_wg)
    local wg_ip, wg_age = get_wg_info()
    local function try_wg()
        if not wg_ip then return nil end
        local r = run_cmd("ip -4 route get " .. controller_ip .. " from " .. wg_ip .. " 2>/dev/null")
        if r:find(" dev " .. wg_iface .. " ", 1, true) then
            return wg_ip, wg_iface, r, true, wg_age
        end
        return nil
    end

    if force_wg or transport_mode == "wg" then
        local ip, via, r, up, age = try_wg()
        if ip then return ip, via, r, up, age end
        if transport_mode == "wg" then return nil, "wg_unavailable", "", false, nil end
    end

    local main_r = run_cmd("ip -4 route get " .. controller_ip .. " 2>/dev/null")
    local first_line = (main_r:match("^[^\n]*") or "") .. " "
    local main_ip = first_line:match(" src (%d+%.%d+%.%d+%.%d+) ")
    local main_dev = first_line:match(" dev (%S+) ")
    local is_direct = main_ip ~= nil and not first_line:find(" via ", 1, true)

    if transport_mode == "lan" then
        if main_ip then return main_ip, main_dev or "lan", main_r, wg_ip ~= nil, wg_age end
        return nil, "no_lan_route", "", wg_ip ~= nil, wg_age
    end

    -- Auto mode: prefer direct link on home LAN, otherwise WireGuard tunnel when travelling
    if is_direct then
        return main_ip, main_dev or "eth0.2", main_r, wg_ip ~= nil, wg_age
    end
    local ip, via, r, up, age = try_wg()
    if ip then return ip, via, r, up, age end
    if main_ip then return main_ip, main_dev or "wan", main_r, wg_ip ~= nil, wg_age end
    return nil, "no_route_to_controller", "", wg_ip ~= nil, wg_age
end

local function read_identity()
    local board = read_file("/tmp/sysinfo/model") .. " " .. read_file("/tmp/sysinfo/board_name")
    assert(board:upper():match("%f[%w]SFT%-?1200%f[%W]"), "model not confirmed")
    local br_mac = read_file("/sys/class/net/br-lan/address"):lower():match("^(%x%x:%x%x:%x%x:%x%x:%x%x:%x%x)")
    assert(br_mac, "br-lan MAC missing")
    local wan_mac = read_file("/sys/class/net/eth0.2/address"):lower():match("^(%x%x:%x%x:%x%x:%x%x:%x%x:%x%x)")
    assert(wan_mac, "eth0.2 MAC missing")
    return br_mac, wan_mac
end

local function write_status(obj)
    if not daemon then return end
    obj.travel = obj.travel or {
        mode = "unknown", uplink = "unknown", internet = "unknown",
        vpn = "unknown", controller = "unknown",
    }
    local tmp = status_path .. ".tmp"
    local f = io.open(tmp, "wb")
    if not f then return end
    f:write(cjson.encode(obj))
    f:close()
    os.rename(tmp, status_path)
end

local function collect_telemetry(br_mac, wan_mac, wlan_id, force_wg, port_plan)
    local src_ip, route_via, route, wg_up, wg_age = select_route(force_wg)
    if not src_ip then return nil, route_via, wg_up, wg_age end

    local s = {
        board = "GL-SFT1200",
        bridge = run_cmd("test -d /sys/class/net/br-lan/brif/eth0.1 && echo yes") == "yes\n",
        route = route,
        mac = wan_mac,
        before = read_file("/proc/stat"),
        mem = read_file("/proc/meminfo"),
        dev = read_file("/proc/net/dev"),
        uptime = read_file("/proc/uptime"),
        radios = {},
    }

    local raw_vaps = {}
    local ok_iw, iw = pcall(require, "iwinfo")
    if ok_iw then
        local ok_u, status = pcall(function()
            return cjson.decode(run_cmd("ubus call network.wireless status 2>/dev/null"))
        end)
        if ok_u and type(status) == "table" then
            for _, rname in ipairs({"radio0", "radio1"}) do
                local radio = status[rname]
                if radio and radio.up == true then
                    local radio_recorded = false
                    for _, v in ipairs(radio.interfaces or {}) do
                        local ifname = v.ifname
                        local vmode = v.config and v.config.mode
                        if type(ifname) == "string" and ifname ~= ""
                           and not ifname:match("^sta")
                           and (not vmode or vmode == "ap") then
                            local ok_c, ch = pcall(function()
                                return iw[iw.type(ifname)].channel(ifname)
                            end)
                            if ok_c and type(ch) == "number" and ch > 0 then
                                if not radio_recorded then
                                    table.insert(s.radios, { name = rname, channel = ch })
                                    radio_recorded = true
                                end
                                local ok_m, mod = pcall(function() return iw[iw.type(ifname)] end)
                                if ok_m and type(mod) == "table" then
                                    local ok_b, bssid = pcall(mod.bssid, ifname)
                                    local bssid_str = (ok_b and type(bssid) == "string" and bssid:match("^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$")) or ""
                                    if bssid_str == "" or bssid_str == "00:00:00:00:00:00" then
                                        bssid_str = read_file("/sys/class/net/" .. ifname .. "/address"):match("^(%x%x:%x%x:%x%x:%x%x:%x%x:%x%x)") or ""
                                    end
                                    local ok_s, ssid = pcall(mod.ssid, ifname)
                                    local ok_p, txp = pcall(mod.txpower, ifname)
                                    local ok_a, assoc = pcall(mod.assoclist, ifname)
                                    local iw_dump = run_cmd("iw dev " .. ifname .. " station dump 2>/dev/null")
                                    raw_vaps[#raw_vaps + 1] = {
                                        ifname = ifname,
                                        radio_name = rname,
                                        radio = (rname == "radio0") and "ng" or "na",
                                        essid = (ok_s and type(ssid) == "string" and ssid) or (v.config and v.config.ssid) or "",
                                        bssid = bssid_str,
                                        channel = ch,
                                        tx_power = (ok_p and type(txp) == "number") and txp or 20,
                                        assoclist = (ok_a and type(assoc) == "table") and assoc or {},
                                        iw_stats = wifi_collect.parse_iw_station_dump(iw_dump),
                                    }
                                end
                            end
                        end
                    end
                end
            end
        end
    end

    socket.sleep(1)
    s.after = read_file("/proc/stat")

    local inf, counters = opal.measure(s)
    local cpu_num = inf["system-stats"] and tonumber(inf["system-stats"].cpu)
    -- Avoid passing missing values to the agent's synthetic defaults.
    if not (inf.uptime and cpu_num and inf.mem_total and inf.mem_used) then
        return nil, "incomplete_proc_sample"
    end
    local if_table, radio_table = {}, {}
    for _, name in ipairs({"eth0.1", "eth0.2"}) do
        local counter = counters[name]
        if counter then
            if_table[#if_table + 1] = {
                name = name, mac = name == "eth0.1" and br_mac or wan_mac,
                rx_bytes = counter.rx_bytes, tx_bytes = counter.tx_bytes,
            }
        end
    end
    for _, r in ipairs(inf.radio_table or {}) do
        radio_table[#radio_table + 1] = {
            name = r.name, radio = r.radio, channel = r.channel,
            ht = r.radio == "na" and 80 or 20, nss = 2,
        }
    end

    local id_lookup = {}
    if type(wlan_id) == "table" then
        for k, v in pairs(wlan_id) do id_lookup[k] = v end
    elseif type(wlan_id) == "string" then
        id_lookup._default = wlan_id
    end
    if uci_wlan_id and not id_lookup._default then id_lookup._default = uci_wlan_id end

    local vap_table = wifi_collect.build_vap_table(raw_vaps, id_lookup)
    local client_count = 0
    local wireless_macs = {}
    local self_macs = { [br_mac] = true, [wan_mac] = true }
    for _, vp in ipairs(vap_table) do
        if vp.bssid and vp.bssid ~= "" then self_macs[vp.bssid:lower()] = true end
        client_count = client_count + (vp.num_sta or 0)
        for _, sta in ipairs(vp.sta_table or {}) do
            if sta.mac then wireless_macs[sta.mac:lower()] = true end
        end
    end

    local port_table, wired_count = port_collect.build_port_table({
        arp_text = read_file("/proc/net/arp"),
        leases_text = read_file("/tmp/dhcp.leases"),
        swconfig_text = run_cmd("swconfig dev switch0 show 2>/dev/null"),
        port_plan = port_plan,
        self_macs = self_macs,
        wireless_macs = wireless_macs,
        -- eth0.1 is shared and cannot identify physical LAN port totals.
        wan_traffic = counters["eth0.2"],
    })

    return {
        mac = br_mac,
        ip = src_ip,
        uptime = inf.uptime,
        cpu = cpu_num,
        mem_total = inf.mem_total,
        mem_used = inf.mem_used,
        if_table = if_table,
        radio_table = radio_table,
        vap_table = vap_table,
        port_table = port_table,
        _vap_count = #vap_table,
        _client_count = client_count,
        _wired_count = wired_count,
        _route_via = route_via,
        _travel = travel and travel.snapshot(route, wg_iface, wg_age, wg_up),
        _wg_up = wg_up,
        _wg_age = wg_age,
    }
end

local br_mac, wan_mac = read_identity()
local saved = state_path and state_store.load(state_path, cjson.decode) or nil
local inform_url = string.format("http://%s:%d/inform", controller_ip, controller_port)

local function build_id_map(st)
    local m = { _default = (st and st.wlan_id) or uci_wlan_id }
    if st and type(st.wlan_id_map) == "table" then
        for k, v in pairs(st.wlan_id_map) do m[k] = v end
    end
    return m
end

local first, first_err
while true do
    first, first_err = collect_telemetry(br_mac, wan_mac, build_id_map(saved), false, saved and saved.port_plan or nil)
    if first then break end
    if not daemon then error(first_err) end
    log_line("WAIT_ROUTE=" .. tostring(first_err))
    socket.sleep(5)
end

local opts = {
    profile = profile,
    mac = br_mac,
    ip = first.ip,
    hostname = hostname,
    inform_url = inform_url,
    inform_ip = controller_ip,
    wlan_id = (saved and saved.wlan_id) or uci_wlan_id,
    wlan_id_map = (saved and saved.wlan_id_map) or {},
    wifi_sig = (saved and saved.wifi_sig) or "",
    port_sig = (saved and saved.port_sig) or "",
    port_plan = (saved and saved.port_plan) or { p1 = 1, p2 = 1 },
    wifi_sync_enabled = wifi_sync_enabled,
    wifi_sync = wifi_sync,
    port_sync = port_sync,
    crypto = crypto,
    json_encode = cjson.encode,
    json_decode = cjson.decode,
    inflate_fn = inflate.zlib_decompress,
}
if saved and saved.mac == br_mac and saved.profile == profile then
    opts.adopted = saved.adopted
    opts.authkey = saved.authkey
    opts.use_gcm = saved.use_gcm
    opts.cfgversion = saved.cfgversion
    opts.interval = saved.interval
    if saved.wlan_id then opts.wlan_id = saved.wlan_id end
    log_line("STATE_LOADED=true")
end

local ag = agent_mod.new(opts)
local current_src_ip = first.ip

local function http_transport(url, pkt)
    assert(url == inform_url, "refusing non-pinned inform_url")
    local tcp = assert(socket.tcp())
    tcp:settimeout(5)
    local ok_b, err_b = tcp:bind(current_src_ip, 0)
    if not ok_b then tcp:close(); return nil, nil, "bind:" .. tostring(err_b) end
    local ok_c, err_c = tcp:connect(controller_ip, controller_port)
    if not ok_c then tcp:close(); return nil, nil, "connect:" .. tostring(err_c) end

    local req = "POST /inform HTTP/1.0\r\n"
        .. "Host: " .. controller_ip .. ":" .. tostring(controller_port) .. "\r\n"
        .. "Content-Type: application/x-binary\r\n"
        .. "Content-Length: " .. tostring(#pkt) .. "\r\n\r\n"
        .. pkt
    local sent, err_s = tcp:send(req)
    if not sent or sent ~= #req then tcp:close(); return nil, nil, "send:" .. tostring(err_s) end
    if not daemon then log_line("INFORM_SENT=" .. tostring(#pkt)) end

    local status_line, err_r = tcp:receive("*l")
    if not status_line then tcp:close(); return nil, nil, "recv:" .. tostring(err_r) end
    local status = tonumber(status_line:match("^HTTP/1%.[01] (%d%d%d)"))
    local content_length = 0
    for _ = 1, 32 do
        local line = tcp:receive("*l")
        if not line or line == "" then break end
        local cl = line:lower():match("^content%-length:%s*(%d+)$")
        if cl then content_length = tonumber(cl) end
    end
    local body = ""
    if not no_adopt and content_length > 0 and content_length <= 262144 then
        body = tcp:receive(content_length) or ""
    end
    tcp:close()
    if not daemon then
        log_line("HTTP=" .. tostring(status or "unknown"))
        log_line("CONTENT_LENGTH=" .. tostring(content_length))
        log_line("CLOSED")
    end
    return status, body
end

local function state_sig(st)
    return table.concat({
        tostring(st.adopted), tostring(st.use_gcm),
        tostring(st.cfgversion), tostring(st.wlan_id),
        tostring(st.wifi_sig), tostring(st.port_sig), tostring(st.interval)
    }, "|")
end

local last_sig = state_sig(ag.state)
local prefer_wg_next = false
local tick = 0
while not max_ticks or tick < max_ticks do
    tick = tick + 1
    local tel, terr, err_wg_up, err_wg_age
    if tick == 1 then
        tel = first
    else
        tel, terr, err_wg_up, err_wg_age = collect_telemetry(br_mac, wan_mac, build_id_map(ag.state), prefer_wg_next, ag.state.port_plan)
    end
    if not tel then
        local delay = ag.next_backoff()
        log_line(string.format("TICK=%d ERR=%s RETRY=%ds", tick, tostring(terr), delay))
        write_status({
            updated = os.time(), profile = profile, controller = inform_url,
            adopted = ag.state.adopted, use_gcm = ag.state.use_gcm,
            ok = false, last_err = tostring(terr), blocked = ag.state.stats.blocked or 0,
            travel = travel and travel.snapshot(nil, wg_iface, err_wg_age, err_wg_up),
        })
        prefer_wg_next = false
        if not max_ticks or tick < max_ticks then socket.sleep(delay) end
    else
        current_src_ip = tel.ip
        ag.state.ip = tel.ip
        local res = ag.tick(http_transport, tel)
        -- Apply synced Wi-Fi SSIDs + local VLAN segmentation ONLY when signature changed
        if wifi_sync_enabled and res.synced_vaps and #res.synced_vaps > 0
           and res.synced_sig and res.synced_sig ~= ag.state.wifi_sig then
            local ok_call, applied_ws, msg_ws = pcall(wifi_sync.apply, res.synced_vaps, run_cmd)
            if ok_call and applied_ws == true then
                ag.state.wifi_sig = res.synced_sig
                log_line("WIFI_SYNC_APPLIED=" .. tostring(msg_ws))
            else
                local err_ws = ok_call and msg_ws or applied_ws
                log_line("WIFI_SYNC_ERR=" .. tostring(err_ws))
            end
        end
        -- Apply per-port LAN VLAN split on switch0 ONLY when port signature changed
        if wifi_sync_enabled and res.synced_ports and res.synced_port_sig
           and res.synced_port_sig ~= ag.state.port_sig then
            local ok_ps, applied, msg_ps = pcall(port_sync.apply, res.synced_ports, run_cmd)
            if ok_ps and applied then
                ag.state.port_sig = res.synced_port_sig
                ag.state.port_plan = res.synced_ports
                log_line("PORT_SYNC_APPLIED=" .. tostring(msg_ps))
            else
                log_line("PORT_SYNC_ERR=" .. (ok_ps and tostring(msg_ps) or "unexpected_error"))
            end
        end
        -- Auto-failover: if direct LAN connect failed in auto mode, try WireGuard on next tick
        if not res.ok and transport_mode == "auto" and tel._route_via ~= wg_iface and tel._wg_up then
            prefer_wg_next = true
        elseif res.ok then
            prefer_wg_next = false
        end
        local sig = state_sig(ag.state)
        if state_path and sig ~= last_sig then
            local ok_s, err_s = state_store.save(state_path, ag.state, cjson.encode)
            if ok_s then
                last_sig = sig
                log_line("STATE_SAVED=true")
            else
                log_line("STATE_SAVE_ERR=" .. tostring(err_s))
            end
        end
        write_status({
            updated = os.time(),
            profile = profile,
            controller = inform_url,
            route_via = tel._route_via,
            travel = travel and travel.finish(tel._travel, res),
            src_ip = tel.ip,
            wg_up = tel._wg_up == true,
            wg_handshake_age = tel._wg_age,
            adopted = ag.state.adopted == true,
            use_gcm = ag.state.use_gcm == true,
            cfgversion = ag.state.cfgversion or "",
            has_wlan_id = (ag.state.wlan_id or uci_wlan_id) ~= nil,
            vaps = tel._vap_count or 0,
            clients = tel._client_count or 0,
            wired_clients = tel._wired_count or 0,
            blocked = ag.state.stats.blocked or 0,
            ok = res.ok == true,
            last_status = res.status,
            last_action = res.action or res.err,
            interval = ag.state.interval,
        })
        log_line(string.format("TICK=%d PROFILE=%s VIA=%s OK=%s STATUS=%s ACTION=%s ADOPTED=%s GCM=%s VAPS=%d WIFI=%d WIRED=%d BLOCKED=%d",
            tick, profile, tostring(tel._route_via), tostring(res.ok), tostring(res.status),
            tostring(res.action or res.err), tostring(ag.state.adopted), tostring(ag.state.use_gcm),
            tel._vap_count or 0, tel._client_count or 0, tel._wired_count or 0, ag.state.stats.blocked or 0))
        if (not max_ticks or tick < max_ticks) and res.delay and res.delay > 0 then
            socket.sleep(res.delay)
        end
    end
end
