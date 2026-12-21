-- Safe Wi-Fi SSID + local VLAN segmentation sync from UniFi system_cfg (Lua 5.1).
-- ONLY touches AP wifi-iface sections and dedicated unifi_v<vid> local bridges/firewall zones.
-- NEVER touches WAN, sta1 repeater, br-lan IP (192.168.8.1), wgclient1, SSH/accounts, or GL.iNet UI.
-- NEVER logs WPA passphrases.
local M = {}

local function trim(s)
    return type(s) == "string" and s:match("^%s*(.-)%s*$") or ""
end

local function is_valid_id(s)
    return type(s) == "string" and #s >= 8 and #s <= 64 and s:match("^[0-9a-fA-F%-]+$") ~= nil
end

local function sh_quote(s)
    return "'" .. tostring(s):gsub("'", "'\\''") .. "'"
end

-- Simple deterministic non-cryptographic signature (31-bit safe for 32-bit MIPS Lua 5.1).
local function djb2_hex(s)
    local h1, h2 = 5381, 52711
    for i = 1, #s do
        local b = string.byte(s, i)
        h1 = (h1 * 33 + b) % 2147483647
        h2 = (h2 * 31 + b) % 2147483647
    end
    return string.format("%08x%08x", h1, h2)
end

-- Parse UniFi system_cfg for user WLANs (aaa.<n> + wireless.<n>).
-- Returns: vaps (sorted list), wlan_id_map ({ [ssid] = id }), sig (change-detection hash)
function M.parse_system_cfg(sys_raw)
    if type(sys_raw) ~= "string" or sys_raw == "" then
        return {}, {}, ""
    end
    local aaa, wireless = {}, {}
    for line in (sys_raw .. "\n"):gmatch("([^\n]*)\n") do
        line = line:gsub("\r$", "")
        local sec, idx, k, v = line:match("^(aaa)%.(%d+)%.([^=]+)=(.*)$")
        if not sec then
            sec, idx, k, v = line:match("^(wireless)%.(%d+)%.([^=]+)=(.*)$")
        end
        if sec then
            local t = (sec == "aaa") and aaa or wireless
            idx = tonumber(idx)
            t[idx] = t[idx] or {}
            t[idx][k] = v
        end
    end

    local indices = {}
    for k in pairs(wireless) do indices[#indices + 1] = k end
    table.sort(indices)

    local vaps = {}
    local wlan_id_map = {}
    local seen = {}

    for _, idx in ipairs(indices) do
        local w = wireless[idx]
        local a = aaa[idx] or {}
        local usage = trim(w.usage or "user")
        local mode = trim(w.mode or "master")
        local w_status = trim(w.status or "enabled")
        local a_status = trim(a.status or "enabled")
        local ssid = trim(w.ssid or a.ssid or "")
        local parent = trim(w.parent or "")

        -- Only user AP VAPs (never mesh backhaul vwire/uplink/downlink or disabled)
        if usage == "user" and mode ~= "managed" and w_status ~= "disabled" and a_status ~= "disabled"
           and ssid ~= "" and not ssid:match("^vwire%-") then
            local radio = nil
            if parent == "wifi0" or parent == "radio0" or parent == "ng" then
                radio = "radio0"
            elseif parent == "wifi1" or parent == "radio1" or parent == "na" then
                radio = "radio1"
            end

            if radio then
                local br = trim(a["br.devname"] or "")
                local vlan = nil
                local vlan_ok = true
                if br ~= "" and br ~= "br0" then
                    vlan = tonumber(br:match("^br0%.(%d+)$"))
                    if not vlan or vlan < 2 or vlan > 150 or vlan % 1 ~= 0 then
                        vlan_ok = false
                    end
                end
                local psk = a["wpa.psk"] or ""
                local psk_ok = (type(psk) == "string" and #psk >= 8)

                if vlan_ok and psk_ok then
                    local wid = trim(a.id or "")
                    if is_valid_id(wid) then
                        wid = wid:lower()
                        wlan_id_map[ssid] = wid
                    else
                        wid = nil
                    end

                    local hidden = (trim(w.hide_ssid or a.hide_ssid or "") == "true")
                    local isolate = (trim(w.l2_isolation or "") == "enabled") or (vlan == 30)
                    local key_id = radio .. "|" .. ssid
                    if not seen[key_id] then
                        seen[key_id] = true
                        vaps[#vaps + 1] = {
                            radio = radio,
                            ssid = ssid,
                            psk = psk,
                            vlan = vlan,
                            wlan_id = wid,
                            hidden = hidden,
                            isolate = isolate,
                        }
                    end
                end
            end
        end
    end

    table.sort(vaps, function(x, y)
        if x.radio ~= y.radio then return x.radio < y.radio end
        if (x.vlan or 0) ~= (y.vlan or 0) then return (x.vlan or 0) < (y.vlan or 0) end
        return x.ssid < y.ssid
    end)

    local parts = {}
    for _, v in ipairs(vaps) do
        parts[#parts + 1] = table.concat({
            v.radio, v.ssid, tostring(v.vlan or 0), tostring(v.wlan_id or ""),
            tostring(v.hidden), tostring(v.isolate), djb2_hex(v.psk or "")
        }, "|")
    end
    -- Reconcile previously overwritten VAPs even when the WLANs are unchanged.
    for i = 2, #vaps do
        if vaps[i].radio == vaps[i-1].radio and vaps[i].vlan == vaps[i-1].vlan then
            parts[#parts+1] = "multi-vap-v2"
            break
        end
    end
    -- Force reconciliation of rt_unifi_v* policy rules whenever any VAP is VLAN-scoped.
    -- Older releases wrote priority 6500, which GL kmwan's fwmark rule at 6000
    -- short-circuited; re-applying makes an already-provisioned router converge to
    -- priority 5500 + in='unifi_v<vid>' on the next setparam.
    for _, v in ipairs(vaps) do
        if v.vlan ~= nil then
            parts[#parts+1] = "vlan-rt-v3"
            break
        end
    end
    return vaps, wlan_id_map, djb2_hex(table.concat(parts, "\n"))
end

local function managed(sec)
    return sec:match("^unifi_v%d+_r[01]$") or sec:match("^unifi_v%d+_r[01]_%d%d%d%d%d$")
end

-- Build the list of UCI commands to apply synced VAPs & isolated local VLAN bridges.
-- Pure function (unit-testable offline!).
function M.build_uci_commands(vaps, existing_unifi_sections)
    local cmds = {}
    local active_wireless = {}
    local active_vlans = {}

    local function uci_set(k, v)
        cmds[#cmds + 1] = "uci set " .. k .. "=" .. sh_quote(v)
    end

    local ordered = {}
    for _, v in ipairs(vaps or {}) do
        if v.radio ~= "radio0" and v.radio ~= "radio1" then return {}, "invalid_radio" end
        if v.vlan ~= nil and (type(v.vlan) ~= "number" or v.vlan < 2 or v.vlan > 150 or v.vlan % 1 ~= 0) then
            return {}, "invalid_vlan"
        end
        if type(v.psk) ~= "string" or #v.psk < 8 then
            return {}, "invalid_psk"
        end
        ordered[#ordered+1] = v
    end
    table.sort(ordered, function(a,b)
        if a.radio ~= b.radio then return a.radio < b.radio end
        if a.vlan ~= b.vlan then return (a.vlan or 0) < (b.vlan or 0) end
        return a.ssid < b.ssid
    end)
    for _, v in ipairs(ordered) do
        local enc = "psk2"
        local vid = v.vlan or 0
        local ridx = v.radio:sub(-1)
        local base = "unifi_v" .. vid .. "_r" .. ridx
        local wsec, ifname = base, "wlan" .. ridx .. "u" .. vid
        local primary = not v.vlan and not active_wireless[base]
        if active_wireless[base] then
            -- Max 9 + 1 + 5 bytes. Resolve suffix collisions in sorted order.
            local seed = tonumber(djb2_hex(v.ssid):sub(1,8),16) % 100000
            for offset = 0, 99999 do
                local suffix = string.format("_%05d", (seed + offset) % 100000)
                if not active_wireless[base .. suffix] then
                    wsec, ifname = base .. suffix, ifname .. suffix
                    break
                end
            end
            if wsec == base then return {}, "vap_limit" end
        end
        active_wireless[wsec] = true
        if primary then
            -- Untagged primary WLAN -> maps to default_radio0 / default_radio1 on br-lan
            local sec = (v.radio == "radio0") and "default_radio0" or "default_radio1"
            uci_set("wireless." .. sec .. ".ssid", v.ssid)
            uci_set("wireless." .. sec .. ".encryption", enc)
            if enc == "psk2" then uci_set("wireless." .. sec .. ".key", v.psk) end
            uci_set("wireless." .. sec .. ".hidden", v.hidden and "1" or "0")
            uci_set("wireless." .. sec .. ".isolate", v.isolate and "1" or "0")
            uci_set("wireless." .. sec .. ".disabled", "0")
        else
            local net = v.vlan and ("unifi_v" .. tostring(vid)) or "lan"
            local oct3 = 100 + vid -- e.g. VLAN 2 -> 192.168.102.1/24, VLAN 30 -> 192.168.130.1/24
            local ip = string.format("192.168.%d.1", oct3)
            local subnet = string.format("192.168.%d.0/24", oct3)

            if v.vlan and not active_vlans[vid] then
                active_vlans[vid] = true
                -- 1. Dedicated local bridge interface
                uci_set("network." .. net, "interface")
                uci_set("network." .. net .. ".type", "bridge")
                uci_set("network." .. net .. ".proto", "static")
                uci_set("network." .. net .. ".ipaddr", ip)
                uci_set("network." .. net .. ".netmask", "255.255.255.0")

                -- 2. Policy routing rule so VLAN clients also exit through WireGuard table 1001.
                -- Priority 5500 must sit below GL kmwan's "fwmark 0x8000/0xf000 -> main"
                -- rule at 6000 (otherwise that rule short-circuits this one and isolated
                -- VLAN traffic leaks out the WAN), yet above the 800 "lookup 9910
                -- suppress_prefixlength 0" rule that resolves local connected subnets.
                -- The "in" constraint limits the rule to traffic entering from this
                -- bridge, so locally generated replies (iif lo, DHCP/DNS sourced from
                -- 192.168.<100+vid>.1) never match it. netifd 2018-12-16 supports rule in/out.
                local rt = "rt_" .. net
                uci_set("network." .. rt, "rule")
                uci_set("network." .. rt .. ".src", subnet)
                uci_set("network." .. rt .. ".lookup", "1001")
                uci_set("network." .. rt .. ".priority", "5500")
                uci_set("network." .. rt .. ".in", net)

                -- 3. Local DHCP server for this VLAN
                uci_set("dhcp." .. net, "dhcp")
                uci_set("dhcp." .. net .. ".interface", net)
                uci_set("dhcp." .. net .. ".start", "100")
                uci_set("dhcp." .. net .. ".limit", "100")
                uci_set("dhcp." .. net .. ".leasetime", "12h")

                -- 4. Segmented firewall zone (isolated from Opal admin UI, br-lan, and home 10.0.0.0/24)
                local z = "zone_" .. net
                uci_set("firewall." .. z, "zone")
                uci_set("firewall." .. z .. ".name", net)
                uci_set("firewall." .. z .. ".network", net)
                uci_set("firewall." .. z .. ".input", "REJECT")
                uci_set("firewall." .. z .. ".output", "ACCEPT")
                uci_set("firewall." .. z .. ".forward", "REJECT")

                -- Allow DHCP + DNS to Opal only
                local r_dhcp = "rule_" .. net .. "_dhcp"
                uci_set("firewall." .. r_dhcp, "rule")
                uci_set("firewall." .. r_dhcp .. ".name", "Allow-" .. net .. "-DHCP")
                uci_set("firewall." .. r_dhcp .. ".src", net)
                uci_set("firewall." .. r_dhcp .. ".proto", "udp")
                uci_set("firewall." .. r_dhcp .. ".dest_port", "67-68")
                uci_set("firewall." .. r_dhcp .. ".target", "ACCEPT")

                local r_dns = "rule_" .. net .. "_dns"
                uci_set("firewall." .. r_dns, "rule")
                uci_set("firewall." .. r_dns .. ".name", "Allow-" .. net .. "-DNS")
                uci_set("firewall." .. r_dns .. ".src", net)
                uci_set("firewall." .. r_dns .. ".proto", "tcp udp")
                uci_set("firewall." .. r_dns .. ".dest_port", "53")
                uci_set("firewall." .. r_dns .. ".target", "ACCEPT")

                -- Block access to home main LAN (10.0.0.0/24) and Opal LAN (192.168.8.0/24)
                local r_blk_home = "rule_" .. net .. "_blk_home"
                uci_set("firewall." .. r_blk_home, "rule")
                uci_set("firewall." .. r_blk_home .. ".name", "Block-" .. net .. "-HomeLAN")
                uci_set("firewall." .. r_blk_home .. ".src", net)
                uci_set("firewall." .. r_blk_home .. ".dest", "*")
                uci_set("firewall." .. r_blk_home .. ".dest_ip", "10.0.0.0/24")
                uci_set("firewall." .. r_blk_home .. ".proto", "all")
                uci_set("firewall." .. r_blk_home .. ".target", "REJECT")

                local r_blk_lan = "rule_" .. net .. "_blk_lan"
                uci_set("firewall." .. r_blk_lan, "rule")
                uci_set("firewall." .. r_blk_lan .. ".name", "Block-" .. net .. "-OpalLAN")
                uci_set("firewall." .. r_blk_lan .. ".src", net)
                uci_set("firewall." .. r_blk_lan .. ".dest", "*")
                uci_set("firewall." .. r_blk_lan .. ".dest_ip", "192.168.8.0/24")
                uci_set("firewall." .. r_blk_lan .. ".proto", "all")
                uci_set("firewall." .. r_blk_lan .. ".target", "REJECT")

                local r_blk_priv = "rule_" .. net .. "_blk_priv"
                uci_set("firewall." .. r_blk_priv, "rule")
                uci_set("firewall." .. r_blk_priv .. ".name", "Block-" .. net .. "-Private192")
                uci_set("firewall." .. r_blk_priv .. ".src", net)
                uci_set("firewall." .. r_blk_priv .. ".dest", "*")
                uci_set("firewall." .. r_blk_priv .. ".dest_ip", "192.168.0.0/16")
                uci_set("firewall." .. r_blk_priv .. ".proto", "all")
                uci_set("firewall." .. r_blk_priv .. ".target", "REJECT")

                -- Forward to wgclient1 (full-tunnel Internet) and wan fallback
                local f_wg = "fwd_" .. net .. "_wg"
                uci_set("firewall." .. f_wg, "forwarding")
                uci_set("firewall." .. f_wg .. ".src", net)
                uci_set("firewall." .. f_wg .. ".dest", "wgclient1")

                local f_wan = "fwd_" .. net .. "_wan"
                uci_set("firewall." .. f_wan, "forwarding")
                uci_set("firewall." .. f_wan .. ".src", net)
                uci_set("firewall." .. f_wan .. ".dest", "wan")
            end

            -- 5. Dedicated AP wifi-iface for this VLAN + radio (unique ifname avoids wlan0/wlan1 collision)
            uci_set("wireless." .. wsec, "wifi-iface")
            uci_set("wireless." .. wsec .. ".device", v.radio)
            uci_set("wireless." .. wsec .. ".ifname", ifname)
            uci_set("wireless." .. wsec .. ".mode", "ap")
            uci_set("wireless." .. wsec .. ".network", net)
            uci_set("wireless." .. wsec .. ".ssid", v.ssid)
            uci_set("wireless." .. wsec .. ".encryption", enc)
            if enc == "psk2" then uci_set("wireless." .. wsec .. ".key", v.psk) end
            uci_set("wireless." .. wsec .. ".hidden", v.hidden and "1" or "0")
            uci_set("wireless." .. wsec .. ".isolate", v.isolate and "1" or "0")
            uci_set("wireless." .. wsec .. ".disabled", "0")
        end
    end

    -- Remove stale managed unifi_v* wireless sections if removed from UniFi
    for _, old_sec in ipairs(existing_unifi_sections or {}) do
        if managed(old_sec) and not active_wireless[old_sec] then
            cmds[#cmds + 1] = "uci -q delete wireless." .. old_sec
        end
    end

    return cmds
end

function M.apply(vaps, run_cmd)
    if not vaps or #vaps == 0 then return false, "no_vaps" end
    local existing, reserved = {}, {}
    local raw = run_cmd("uci show wireless 2>/dev/null") or ""
    if raw == "" then return false, "wireless_unavailable" end
    for line in raw:gmatch("[^\r\n]+") do
        local sec = line:match("^wireless%.([^.=%s]+)")
        local name = line:match("^wireless%.[^.=%s]+%.ifname=['\"]?([%w_]+)['\"]?$")
        if name and not managed(sec) then reserved[name] = true end
        if sec and (managed(sec) or sec:match("^default_radio[01]$")) then
            if line:match("%.ifname=['\"]?sta1['\"]?$") or line:match("%.mode=['\"]?sta['\"]?$") then
                return false, "protected_station"
            end
            if managed(sec) and line:match("=wifi%-iface$") then existing[#existing+1] = sec end
        end
    end
    local cmds, err = M.build_uci_commands(vaps, existing)
    if err then return false, err end
    if #cmds == 0 then return false, "no_cmds" end

    for _, c in ipairs(cmds) do
        local name = c:match("^uci set wireless%.[%w_]+%.ifname='([%w_]+)'$")
        if name and reserved[name] then return false, "ifname_in_use" end
    end

    local function run_checked(cmd, label)
        local out = run_cmd("(" .. cmd .. ") >/dev/null 2>&1 && echo __OK__ || echo __FAIL__")
        if type(out) ~= "string" or not out:match("__OK__") or out:match("__FAIL__") then
            return false, label
        end
        return true
    end

    for _, c in ipairs(cmds) do
        local ok, err_c = run_checked(c, "uci_apply_failed")
        if not ok then return false, err_c end
    end
    for _, pkg in ipairs({"wireless", "network", "dhcp", "firewall"}) do
        local ok, err_c = run_checked("uci commit " .. pkg, "uci_commit_failed:" .. pkg)
        if not ok then return false, err_c end
    end
    -- Reload services safely (never drops SSH on br-lan)
    local reloads = {
        { "/etc/init.d/network reload", "reload_failed:network" },
        { "/etc/init.d/dnsmasq reload", "reload_failed:dnsmasq" },
        { "/etc/init.d/firewall reload", "reload_failed:firewall" },
        { "wifi reload", "reload_failed:wifi" },
    }
    for _, r in ipairs(reloads) do
        local ok, err_r = run_checked(r[1], r[2])
        if not ok then return false, err_r end
    end
    return true, "applied:" .. tostring(#vaps)
end

return M
