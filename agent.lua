-- Continuous UniFi inform agent with strict command filter (Lua 5.1).
-- Preserves all router functions: blocks system_cfg, cmd, upgrade, reboot, setdefault,
-- inform_url redirection, and post-adoption authkey rotation.
local M = {}

M.DEFAULT_KEY = "ba86f2bbe107c7c57eb5f2690775c712"

M.PROFILES = {
    U7IW = {
        model = "U7IW",
        platform = "U7IW",
        version = "6.8.2.15592",
        required_version = "6.0.0",
        bootrom_version = "",
        description = "UniFi AC In-Wall (Wi-Fi 5, 2 radios, 1 uplink + 2 LAN)",
    },
    U7HD = {
        model = "U7HD",
        platform = "U7HD",
        version = "6.8.2.15592",
        required_version = "6.0.0",
        bootrom_version = "",
        description = "UniFi AC HD (Wi-Fi 5, 2 radios, 2 RJ45)",
    },
    U6IW = {
        model = "U6IW",
        platform = "U6IW",
        version = "8.8.16.20189",
        required_version = "6.0.0",
        bootrom_version = "",
        description = "UniFi 6 In-Wall (Wi-Fi 6 fallback, 4 LAN)",
    },
}

local ARRAY_FIELDS = {
    if_table = '"if_table":[]',
    radio_table = '"radio_table":[]',
    radio_table_stats = '"radio_table_stats":[]',
    vap_table = '"vap_table":[]',
    scan_radio_table = '"scan_radio_table":[]',
    port_table = '"port_table":[]',
    lldp_table = '"lldp_table":[]',
    sta_table = '"sta_table":[]',
    mac_table = '"mac_table":[]',
    scan_table = '"scan_table":[]',
}

function M.fix_empty_arrays(json_str)
    return (json_str:gsub('"([%w_]+)":{}', function(name)
        return ARRAY_FIELDS[name] or ('"' .. name .. '":{}')
    end))
end

local function is_hex32(s)
    return type(s) == "string" and #s == 32 and s:match("^[0-9a-fA-F]+$") ~= nil
end

local function is_mac(s)
    if type(s) ~= "string" then return false end
    local m = s:lower():match("^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$")
    if not m or m == "00:00:00:00:00:00" then return false end
    return tonumber(m:sub(1, 2), 16) % 2 == 0
end

local function clamp_interval(v)
    if type(v) ~= "number" or v % 1 ~= 0 then return nil end
    if v < 5 or v > 300 then return nil end
    return v
end

local function extract_host(url)
    if type(url) ~= "string" then return nil end
    return url:match("^https?://([^/:]+)")
end

function M.new(opts)
    assert(type(opts) == "table", "agent: opts table required")
    local profile_name = opts.profile or "U7IW"
    local profile = assert(M.PROFILES[profile_name], "agent: unknown profile " .. tostring(profile_name))
    assert(is_mac(opts.mac), "agent: invalid MAC")
    assert(type(opts.ip) == "string" and opts.ip ~= "", "agent: ip required")
    assert(type(opts.inform_url) == "string" and opts.inform_url:match("^https?://%S+$"),
        "agent: valid inform_url required")

    local crypto = assert(opts.crypto, "agent: crypto module required")
    local json_encode = assert(opts.json_encode, "agent: json_encode required")
    local json_decode = assert(opts.json_decode, "agent: json_decode required")
    local inflate_fn = opts.inflate_fn
    local iv_fn = opts.iv_fn
    local wifi_sync = opts.wifi_sync
    local port_sync = opts.port_sync

    local state = {
        mac = opts.mac:lower(),
        ip = opts.ip,
        hostname = opts.hostname or "Opal-UTR",
        inform_url = opts.inform_url,
        inform_ip = opts.inform_ip or extract_host(opts.inform_url) or "",
        profile_name = profile_name,
        profile = profile,
        authkey = (is_hex32(opts.authkey) and opts.authkey:lower()) or M.DEFAULT_KEY,
        adopted = opts.adopted == true,
        use_gcm = opts.use_gcm == true,
        cfgversion = opts.cfgversion or "",
        wlan_id = (type(opts.wlan_id) == "string" and opts.wlan_id:match("^[0-9a-fA-F%-]+$")) and opts.wlan_id:lower() or nil,
        wlan_id_map = (type(opts.wlan_id_map) == "table") and opts.wlan_id_map or {},
        wifi_sig = (type(opts.wifi_sig) == "string") and opts.wifi_sig or "",
        port_sig = (type(opts.port_sig) == "string") and opts.port_sig or "",
        port_plan = (type(opts.port_plan) == "table") and opts.port_plan or { p1 = 1, p2 = 1 },
        wifi_sync_enabled = opts.wifi_sync_enabled == true,
        country_code = opts.country_code or 124, -- CA
        interval = clamp_interval(opts.interval) or 10,
        failures = 0,
        last_uptime = nil,
        stats = { sent = 0, http_200 = 0, http_404 = 0, errors = 0, blocked = 0, accepted = 0 },
        audit = {},
    }

    local function record(kind, detail)
        state.audit[#state.audit + 1] = { kind = kind, detail = detail }
        if kind:sub(1, 8) == "blocked:" then
            state.stats.blocked = state.stats.blocked + 1
        elseif kind:sub(1, 9) == "accepted:" then
            state.stats.accepted = state.stats.accepted + 1
        end
    end

    local self = { state = state }

    function self.build_payload(tel)
        tel = tel or {}
        if tel.mac and tel.mac:lower() ~= state.mac then
            return nil, "identity_changed"
        end
        if type(tel.uptime) ~= "number" or tel.uptime < 0 then
            return nil, "uptime_missing"
        end
        if state.last_uptime and tel.uptime < state.last_uptime then
            return nil, "uptime_rollback"
        end
        state.last_uptime = tel.uptime

        -- Never synthesize unmeasured values: omit the fields instead.
        local mem_total = tonumber(tel.mem_total)
        local mem_used = tonumber(tel.mem_used)
        local mem_pct = (mem_total and mem_total > 0 and mem_used)
            and math.floor(mem_used * 100 / mem_total + 0.5) or nil
        local cpu_pct = tonumber(tel.cpu)
        local mem_buffer = tonumber(tel.mem_buffer)

        local payload = {
            _type = "state",
            ["default"] = not state.adopted,
            state = state.adopted and 2 or 0,
            locating = false,
            isolated = false,
            mac = state.mac,
            serial = state.mac:gsub(":", ""),
            model = profile.model,
            platform = profile.platform,
            version = profile.version,
            required_version = profile.required_version,
            bootrom_version = profile.bootrom_version,
            hostname = state.hostname,
            ip = tel.ip or state.ip,
            inform_url = state.inform_url,
            inform_ip = state.inform_ip,
            inform_min_interval = 10,
            cfgversion = state.cfgversion,
            country_code = state.country_code,
            fw_caps = 0x110,
            uptime = math.floor(tel.uptime),
            time = tel.time or os.time(),
            if_table = tel.if_table or {},
            radio_table = tel.radio_table or {},
            radio_table_stats = tel.radio_table_stats or {},
            vap_table = tel.vap_table or {},
            scan_radio_table = {},
            port_table = tel.port_table or {},
            lldp_table = {},
        }
        if mem_total then payload.mem_total = mem_total end
        if mem_used then payload.mem_used = mem_used end
        if mem_total or mem_used or mem_buffer then
            local sys_stats = {}
            if mem_total then sys_stats.mem_total = mem_total end
            if mem_used then sys_stats.mem_used = mem_used end
            if mem_buffer then sys_stats.mem_buffer = mem_buffer end
            payload.sys_stats = sys_stats
        end
        local system_stats = { uptime = tostring(math.floor(tel.uptime)) }
        if cpu_pct then system_stats.cpu = tostring(cpu_pct) end
        if mem_pct then system_stats.mem = tostring(mem_pct) end
        payload["system-stats"] = system_stats
        return payload
    end

    function self.encode_inform(tel)
        local payload, err = self.build_payload(tel)
        if not payload then return nil, err end
        local raw_json = M.fix_empty_arrays(json_encode(payload))
        local iv = iv_fn and iv_fn() or nil
        local pkt = crypto.tnbu_encode(raw_json, state, iv)
        return pkt, raw_json
    end

    function self.handle_response(resp)
        if type(resp) ~= "table" then
            record("blocked:invalid_response", "not_a_table")
            return { action = "blocked", reason = "not_a_table", immediate = false }
        end

        local rtype = resp._type
        if type(rtype) ~= "string" then
            record("blocked:invalid_response", "missing_type")
            return { action = "blocked", reason = "missing_type", immediate = false }
        end

        if rtype == "noop" then
            local iv = clamp_interval(resp.interval)
            if iv then
                state.interval = iv
            elseif resp.interval ~= nil then
                record("blocked:noop:invalid_interval", tostring(resp.interval))
            end
            record("accepted:noop", "interval=" .. tostring(state.interval))
            return { action = "noop", interval = state.interval, immediate = false }
        end

        if rtype == "setparam" then
            local immediate = false
            local newly_adopted = false
            local blocked_sys_cfg = false
            local gcm_enabled = false
            local cfg_updated = false

            local iv = clamp_interval(resp.interval)
            if iv then state.interval = iv end

            if type(resp.mgmt_cfg) == "string" then
                for line in (resp.mgmt_cfg .. "\n"):gmatch("([^\n]*)\n") do
                    local k, v = line:match("^([^=]+)=(.*)$")
                    if k and v then
                        if k == "authkey" then
                            if not state.adopted and is_hex32(v) then
                                state.authkey = v:lower()
                                state.adopted = true
                                newly_adopted = true
                                immediate = true
                                record("accepted:mgmt_cfg:authkey", "initial_adoption")
                            elseif state.adopted then
                                record("blocked:mgmt_cfg:authkey_rotation", "already_adopted")
                            else
                                record("blocked:mgmt_cfg:authkey_invalid", "bad_format")
                            end
                        elseif k == "use_aes_gcm" then
                            if v == "true" then
                                if not state.use_gcm then
                                    state.use_gcm = true
                                    gcm_enabled = true
                                    immediate = true
                                end
                                record("accepted:mgmt_cfg:use_aes_gcm", "true")
                            elseif state.use_gcm then
                                record("blocked:mgmt_cfg:gcm_downgrade", "refused")
                            else
                                record("ignored:mgmt_cfg:use_aes_gcm", "false")
                            end
                        elseif k == "cfgversion" then
                            if v ~= "" and v:match("^[%w%._%-]+$") then
                                if state.cfgversion ~= v then
                                    state.cfgversion = v
                                    cfg_updated = true
                                    immediate = true
                                end
                                record("accepted:mgmt_cfg:cfgversion", v)
                            else
                                record("blocked:mgmt_cfg:cfgversion", "invalid")
                            end
                        elseif k == "inform_url" then
                            if v == state.inform_url then
                                record("accepted:mgmt_cfg:inform_url", "unchanged")
                            else
                                record("blocked:mgmt_cfg:inform_url_redirect", "pinned")
                            end
                        else
                            -- Never log value (may contain tokens/URLs)
                            record("ignored:mgmt_cfg:" .. k, "noop")
                        end
                    end
                end
            end

            -- Top-level cfgversion fallback if not set in mgmt_cfg
            if not cfg_updated and type(resp.cfgversion) == "string"
               and resp.cfgversion ~= "" and resp.cfgversion:match("^[%w%._%-]+$") then
                if state.cfgversion ~= resp.cfgversion then
                    state.cfgversion = resp.cfgversion
                    cfg_updated = true
                    immediate = true
                end
                record("accepted:setparam:cfgversion", resp.cfgversion)
            end

            -- STRICT FILTER: never apply WAN/LAN/DHCP/accounts/cron from system_cfg.
            -- Extract wlan_id_map (read-only) and optionally return parsed Wi-Fi VAPs + per-port VLAN plan when wifi_sync_enabled.
            local synced_vaps, synced_sig = nil, nil
            local synced_ports, synced_port_sig = nil, nil
            if resp.system_cfg ~= nil then
                blocked_sys_cfg = true
                local sz = type(resp.system_cfg) == "string" and #resp.system_cfg or 0
                record("blocked:system_cfg", "bytes=" .. tostring(sz))
                if type(resp.system_cfg) == "string" then
                    local known_vlans = {}
                    if wifi_sync and type(wifi_sync.parse_system_cfg) == "function" then
                        local vaps, id_map, sig = wifi_sync.parse_system_cfg(resp.system_cfg)
                        for _, v in ipairs(vaps or {}) do
                            if v.vlan then known_vlans[v.vlan] = true end
                        end
                        for ssid, wid in pairs(id_map or {}) do
                            state.wlan_id_map[ssid] = wid
                            if not state.wlan_id then state.wlan_id = wid end
                        end
                        if state.wifi_sync_enabled and #vaps > 0 then
                            synced_vaps = vaps
                            synced_sig = sig
                            record("accepted:system_cfg:wifi_sync", "vaps=" .. tostring(#vaps))
                        end
                    else
                        for line in (resp.system_cfg .. "\n"):gmatch("([^\n]*)\n") do
                            local wid = line:match("^aaa%.%d+%.id=([0-9a-fA-F%-]+)%s*$")
                            if wid and #wid >= 8 and #wid <= 64 then
                                state.wlan_id = wid:lower()
                                record("accepted:system_cfg:wlan_id_readonly", state.wlan_id)
                                break
                            end
                        end
                    end
                    if state.wifi_sync_enabled and port_sync and type(port_sync.parse_system_cfg) == "function" then
                        local pplan, psig = port_sync.parse_system_cfg(resp.system_cfg, known_vlans)
                        if pplan then
                            synced_ports = pplan
                            synced_port_sig = psig
                            record("accepted:system_cfg:port_sync", psig)
                        else
                            record("blocked:system_cfg:port_sync", psig)
                        end
                    end
                end
            end

            return {
                action = "setparam",
                immediate = immediate,
                newly_adopted = newly_adopted,
                gcm_enabled = gcm_enabled,
                cfg_updated = cfg_updated,
                blocked_system_cfg = blocked_sys_cfg,
                synced_vaps = synced_vaps,
                synced_sig = synced_sig,
                synced_ports = synced_ports,
                synced_port_sig = synced_port_sig,
                interval = state.interval,
            }
        end

        if rtype == "cmd" then
            local cmd_name = type(resp.cmd) == "string" and resp.cmd or "unknown"
            record("blocked:cmd:" .. cmd_name, "forbidden")
            return { action = "blocked", reason = "cmd:" .. cmd_name, immediate = false }
        end

        if rtype == "upgrade" or rtype == "reboot" or rtype == "setdefault" then
            record("blocked:" .. rtype, "forbidden")
            return { action = "blocked", reason = rtype, immediate = false }
        end

        record("blocked:unknown:" .. rtype, "forbidden")
        return { action = "blocked", reason = "unknown:" .. rtype, immediate = false }
    end

    function self.next_backoff()
        state.failures = math.min(state.failures + 1, 5)
        return math.min(5 * (2 ^ (state.failures - 1)), 60)
    end

    function self.tick(transport, tel)
        local pkt, err = self.encode_inform(tel)
        if not pkt then
            state.stats.errors = state.stats.errors + 1
            record("error:encode", tostring(err))
            return { ok = false, err = err, delay = self.next_backoff() }
        end

        state.stats.sent = state.stats.sent + 1
        local status, body, terr = transport(state.inform_url, pkt)
        if not status then
            state.stats.errors = state.stats.errors + 1
            record("error:transport", tostring(terr or "failed"))
            return { ok = false, err = terr or "transport_failed", delay = self.next_backoff() }
        end

        if status == 404 then
            state.stats.http_404 = state.stats.http_404 + 1
            -- HTTP 404 with empty body is normal while awaiting adoption
            if not state.adopted then
                state.failures = 0
                return { ok = true, status = 404, action = "pending_adoption", delay = state.interval }
            end
            return { ok = false, status = 404, err = "unexpected_404", delay = self.next_backoff() }
        end

        if status ~= 200 then
            state.stats.errors = state.stats.errors + 1
            record("error:http", "status=" .. tostring(status))
            return { ok = false, status = status, err = "http_" .. tostring(status), delay = self.next_backoff() }
        end

        state.stats.http_200 = state.stats.http_200 + 1
        if type(body) ~= "string" or #body == 0 then
            state.failures = 0
            return { ok = true, status = 200, action = "empty_200", delay = state.interval }
        end

        local ok_dec, plain = pcall(crypto.tnbu_decode, body, state, inflate_fn)
        if not ok_dec then
            state.stats.errors = state.stats.errors + 1
            record("blocked:decrypt_error", tostring(plain))
            return { ok = false, status = 200, err = "decrypt_failed", delay = self.next_backoff() }
        end

        local ok_json, resp = pcall(json_decode, plain)
        if not ok_json then
            state.stats.errors = state.stats.errors + 1
            record("blocked:json_error", "invalid_json")
            return { ok = false, status = 200, err = "invalid_json", delay = self.next_backoff() }
        end

        state.failures = 0
        local res = self.handle_response(resp)
        res.ok = true
        res.status = 200
        res.delay = res.immediate and 0 or state.interval
        return res
    end

    function self.run_loop(transport, tel_fn, sleep_fn, max_ticks)
        local results = {}
        local n = 0
        while not max_ticks or n < max_ticks do
            n = n + 1
            local r = self.tick(transport, tel_fn(n))
            results[n] = r
            if (not max_ticks or n < max_ticks) and r.delay and r.delay > 0 then
                sleep_fn(r.delay)
            end
        end
        return results
    end

    return self
end

return M
