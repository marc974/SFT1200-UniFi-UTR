-- Safe per-port Native + Tagged VLAN (802.1Q trunk) sync from UniFi system_cfg onto switch0 (Lua 5.1).
-- Maps U7IW Port 1 -> swport 1 (LAN 1), Port 2 -> swport 2 (LAN 2).
-- Supports Native VLAN + Tagged VLAN Management (Allow All, Block All, Custom).
-- NEVER touches vlan_wan (swport 0, vlan 2, eth0.2).
-- Note: sfax8_eswitch exposes port link speed as read-only (Auto-Negotiate only).
local M = {}

local function trim(s)
    return type(s) == "string" and s:match("^%s*(.-)%s*$") or ""
end

local function sh_quote(s)
    return "'" .. tostring(s):gsub("'", "'\\''") .. "'"
end

local function valid_vid(vid)
    return type(vid) == "number" and vid >= 1 and vid <= 4094 and vid == math.floor(vid)
end

-- Real 802.1Q tag on switch0 for VLAN 1 and VLAN >= 3.
-- Hardware switch VLAN 2 is reserved for vlan_wan (swport 0, eth0.2), so logical
-- UniFi VLAN 2 is remapped to hardware VID 102 (eth0.102). Because of this remap:
--   * logical VLAN 2 and logical VLAN 102 cannot coexist (rejected by validate_plan),
--   * tagged LAN frames for logical VLAN 2 use 802.1Q tag 102 on the wire.
function M.sw_vlan_id(unifi_vid)
    if not valid_vid(unifi_vid) then return nil end
    if unifi_vid == 2 then return 102 end
    return unifi_vid
end

-- Legacy releases mapped every non-1 VLAN to hardware VID (100 + vid), e.g. v30 -> 130.
-- Accepted only when reading/migrating pre-existing sw_unifi_v<vid> sections.
local function legacy_sw_vlan_id(unifi_vid)
    if not valid_vid(unifi_vid) or unifi_vid == 1 then return nil end
    local legacy = 100 + unifi_vid
    if legacy <= 4094 and legacy ~= 2 and legacy ~= M.sw_vlan_id(unifi_vid) then
        return legacy
    end
    return nil
end

local function validate_plan(plan)
    if type(plan) ~= "table" then return nil, "no_plan" end
    local by_switch_vid = {}
    local has_vlan1_anywhere = false
    local function register(vid)
        if not valid_vid(vid) then return nil, "invalid_vlan" end
        local sw_vid = M.sw_vlan_id(vid)
        if by_switch_vid[sw_vid] and by_switch_vid[sw_vid] ~= vid then
            return nil, "switch_vlan_collision"
        end
        by_switch_vid[sw_vid] = vid
        if vid == 1 then has_vlan1_anywhere = true end
        return true
    end
    for i = 1, 2 do
        local native, tags = plan["p" .. i], plan["t" .. i]
        local ok, why = register(native)
        if not ok then return nil, why end
        if type(tags) ~= "table" then return nil, "invalid_tags" end
        local count, seen = 0, {}
        for index, vid in pairs(tags) do
            if type(index) ~= "number" or index < 1 or index > #tags or index ~= math.floor(index) then
                return nil, "invalid_tags"
            end
            ok, why = register(vid)
            if not ok then return nil, why end
            if seen[vid] or vid == native then return nil, "invalid_tags" end
            count = count + 1
            seen[vid] = true
        end
        if count ~= #tags then return nil, "invalid_tags" end
    end
    -- Admin access requires at least one wired LAN port to be NATIVE (untagged)
    -- on VLAN 1. A host without 802.1Q tagging lands in the native VLAN, so a
    -- tagged-only VLAN 1 would drop SSH/LuCI off br-lan.
    --   "vlan1_admin_tagged_only": VLAN 1 present, but only as a tagged member.
    --   "vlan1_admin_lockout":     VLAN 1 absent from both LAN ports.
    if plan.p1 ~= 1 and plan.p2 ~= 1 then
        if has_vlan1_anywhere then return nil, "vlan1_admin_tagged_only" end
        return nil, "vlan1_admin_lockout"
    end
    return by_switch_vid
end

-- Accept only a complete, unambiguous LAN matrix.
function M.parse_system_cfg(sys_raw, allowed_vlans)
    if type(sys_raw) ~= "string" then return nil, "no_switch_config" end
    local fields, slots, pvid = {}, {}, {}
    for line in (sys_raw .. "\n"):gmatch("([^\n]*)\n") do
        local key, value = line:match("^%s*(switch%.[^=%s]+)%s*=(.*)$")
        if key then
            value = trim(value)
            if fields[key] and fields[key] ~= value then return nil, "conflicting_switch_field" end
            fields[key] = value
            local slot = key:match("^switch%.vlan%.(%d+)%.")
            if slot then slots[slot] = true end
        end
    end

    if fields["switch.status"] ~= "enabled" or fields["switch.vlan.status"] ~= "enabled" then
        return nil, "switch_vlan_not_enabled"
    end

    local plan = { t1 = {}, t2 = {} }
    for i = 1, 2 do
        local value = fields["switch.port." .. i .. ".pvid"]
        if value then
            pvid[i] = value:match("^%d+$") and tonumber(value)
            if not valid_vid(pvid[i]) then return nil, "invalid_native_vlan" end
        end
    end

    local by_vid, inferred, tagged = {}, {}, { {}, {} }
    for slot in pairs(slots) do
        local prefix = "switch.vlan." .. slot
        local value = fields[prefix .. ".id"] or ""
        local vid = value:match("^%d+$") and tonumber(value)
        if not valid_vid(vid) then return nil, "invalid_vlan" end
        if by_vid[vid] then return nil, "duplicate_vlan" end
        local status = fields[prefix .. ".status"]
        if status and status ~= "disabled" and status ~= "enabled" then
            return nil, "invalid_vlan_status"
        end
        local enabled = status ~= "disabled"
        by_vid[vid] = { enabled = enabled, modes = {} }
        if enabled then
            local mode = fields[prefix .. ".mode"]
            if mode and mode ~= "tagged" and mode ~= "untagged" and mode ~= "none" then
                return nil, "invalid_vlan_mode"
            end
            local has_explicit_port_mode = (fields[prefix .. ".port.1.mode"] ~= nil) or
                                           (fields[prefix .. ".port.2.mode"] ~= nil)
            for i = 1, 2 do
                local port_mode = fields[prefix .. ".port." .. i .. ".mode"]
                by_vid[vid].modes[i] = port_mode
                if port_mode == "untagged" then
                    if inferred[i] then return nil, "ambiguous_native_vlan" end
                    inferred[i] = vid
                elseif port_mode == "tagged" then
                    tagged[i][#tagged[i] + 1] = vid
                elseif port_mode == nil then
                    if mode == "tagged" then
                        if has_explicit_port_mode or not pvid[i] then
                            return nil, "ambiguous_tagged_membership"
                        elseif pvid[i] ~= vid then
                            tagged[i][#tagged[i] + 1] = vid
                        end
                    end
                elseif port_mode ~= "none" then
                    return nil, "invalid_port_mode"
                end
            end
        end
    end

    local function is_allowed(vid)
        return vid == 1 or not allowed_vlans or allowed_vlans[vid] == true
    end

    for i = 1, 2 do
        local vid = pvid[i] or inferred[i]
        local slot = by_vid[vid]
        if not vid or (inferred[i] and inferred[i] ~= vid) or
           (slot and (not slot.enabled or slot.modes[i] == "none")) then
            return nil, "invalid_native_vlan"
        end
        if not is_allowed(vid) then return nil, "unavailable_vlan" end
        for _, tag in ipairs(tagged[i]) do
            if not is_allowed(tag) then return nil, "unavailable_vlan" end
        end
        plan["p" .. i] = vid
        table.sort(tagged[i])
        plan["t" .. i] = tagged[i]
    end
    local ok, why = validate_plan(plan)
    if not ok then return nil, why end

    local function fmt_t(list)
        local s = {}
        for _, v in ipairs(list) do s[#s + 1] = tostring(v) end
        return #s > 0 and (":" .. table.concat(s, ",")) or ""
    end
    local sig = string.format("p1=%d%s|p2=%d%s", plan.p1, fmt_t(plan.t1), plan.p2, fmt_t(plan.t2))
    return plan, sig
end

-- Build UCI commands for Native + Tagged VLANs on switch0.
-- Pure function (unit-testable offline!).
function M.build_uci_commands(plan, existing_sw_vlans)
    local ok, why = validate_plan(plan)
    if not ok then return nil, why end
    local p1, p2 = plan.p1, plan.p2
    local t1_set, t2_set = {}, {}
    for _, v in ipairs(plan.t1 or {}) do t1_set[v] = true end
    for _, v in ipairs(plan.t2 or {}) do t2_set[v] = true end

    local cmds = {}
    local function uci_set(k, v)
        cmds[#cmds + 1] = "uci set " .. k .. "=" .. sh_quote(v)
    end

    -- 1. Update vlan_lan (sw VLAN 1, eth0.1 -> br-lan)
    -- Always preserve at least one wired LAN port (1 or 2) NATIVE on VLAN 1 for
    -- admin access. validate_plan() already enforces it; keep this defensive guard.
    if p1 ~= 1 and p2 ~= 1 then return nil, "vlan1_admin_tagged_only" end
    local lan_ports = {}
    if p1 == 1 then lan_ports[#lan_ports + 1] = "1"
    elseif t1_set[1] then lan_ports[#lan_ports + 1] = "1t" end
    if p2 == 1 then lan_ports[#lan_ports + 1] = "2"
    elseif t2_set[1] then lan_ports[#lan_ports + 1] = "2t" end
    if #lan_ports == 0 then return nil, "vlan1_admin_lockout" end
    lan_ports[#lan_ports + 1] = "5t"
    uci_set("network.vlan_lan.ports", table.concat(lan_ports, " "))

    -- 2. Collect all non-1 VLANs used (either untagged or tagged on Port 1 / Port 2)
    local by_vid = {}
    local function add_port(vid, tok)
        if vid == 1 then return end
        by_vid[vid] = by_vid[vid] or {}
        by_vid[vid][#by_vid[vid] + 1] = tok
    end

    if p1 ~= 1 then add_port(p1, "1") end
    for _, vid in ipairs(plan.t1 or {}) do
        if vid ~= 1 and vid ~= p1 then add_port(vid, "1t") end
    end
    if p2 ~= 1 then add_port(p2, "2") end
    for _, vid in ipairs(plan.t2 or {}) do
        if vid ~= 1 and vid ~= p2 then add_port(vid, "2t") end
    end

    local vids = {}
    for vid in pairs(by_vid) do vids[#vids + 1] = vid end
    table.sort(vids)

    local active_sw = {}
    for _, vid in ipairs(vids) do
        local sw_vid = M.sw_vlan_id(vid)
        local sw_sec = "sw_unifi_v" .. tostring(vid)
        local net = "unifi_v" .. tostring(vid)
        local ifname = "eth0." .. tostring(sw_vid)
        active_sw[sw_sec] = true

        local plist = by_vid[vid]
        plist[#plist + 1] = "5t"
        uci_set("network." .. sw_sec, "switch_vlan")
        uci_set("network." .. sw_sec .. ".device", "switch0")
        uci_set("network." .. sw_sec .. ".vlan", tostring(sw_vid))
        uci_set("network." .. sw_sec .. ".ports", table.concat(plist, " "))
        uci_set("network." .. net .. ".ifname", ifname)
    end

    -- 3. Clean up stale sw_unifi_v* sections no longer assigned to any LAN port
    for _, old_sec in ipairs(existing_sw_vlans or {}) do
        local old_vid = old_sec:match("^sw_unifi_v(%d+)$")
        if old_vid and valid_vid(tonumber(old_vid)) and tonumber(old_vid) ~= 1 and not active_sw[old_sec] then
            cmds[#cmds + 1] = "uci -q delete network." .. old_sec
            cmds[#cmds + 1] = "uci -q delete network.unifi_v" .. old_vid .. ".ifname"
        end
    end

    return cmds
end

-- run_cmd returns stdout only on Lua 5.1. Use a shell success marker for
-- each operation and discard diagnostics which could contain config values.
local function checked(run_cmd, command)
    local ok, output = pcall(run_cmd, "(" .. command .. ") 2>/dev/null && printf '\n__OPAL_PORT_OK__\n'")
    if not ok or type(output) ~= "string" then return nil end
    return output:match("^(.*)\n__OPAL_PORT_OK__\n$")
end

local function lan_ports_only(value)
    local allowed, seen = { ["1"] = true, ["2"] = true, ["5t"] = true }, {}
    for token in (value or ""):gmatch("%S+") do
        local port = token:match("^([12])t$") or token
        if not allowed[port] or seen[port] then return false end
        seen[port] = true
    end
    return seen["5t"] == true
end

local function parse_uci_show(raw)
    local out = {}
    for key, value in raw:gmatch("([^\n=]+)=([^\n]*)") do
        out[key] = value:match("^'([^']*)'$") or value
    end
    return out
end

local function list_has_token(value, target)
    for token in (value or ""):gmatch("%S+") do
        if token == target then return true end
    end
    return false
end

local function is_valid_ipv4(ip)
    if type(ip) ~= "string" then return false end
    local a, b, c, d = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not a then return false end
    a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
    return a <= 255 and b <= 255 and c <= 255 and d <= 255
end

local function is_valid_cidr(cidr)
    if type(cidr) ~= "string" then return false end
    local ip, mask = cidr:match("^([^/]+)/(%d+)$")
    if not ip then return false end
    local m = tonumber(mask)
    return is_valid_ipv4(ip) and m and m >= 0 and m <= 32
end

function M.apply(plan, run_cmd)
    local desired, why = validate_plan(plan)
    if not desired then return false, why end

    local pending = checked(run_cmd, "uci changes network")
    if pending == nil then return false, "uci_changes_failed" end
    if pending ~= "" then return false, "uci_network_pending" end
    local raw = checked(run_cmd, "uci show network")
    if not raw then return false, "uci_show_failed" end

    local before = parse_uci_show(raw)
    local existing = {}

    local lan = "network.vlan_lan"
    if before[lan] ~= "switch_vlan" or before[lan .. ".device"] ~= "switch0" or
       before[lan .. ".vlan"] ~= "1" or not lan_ports_only(before[lan .. ".ports"]) then
        return false, "unexpected_vlan_lan"
    end

    for key, kind in pairs(before) do
        local vid_text = key:match("^network%.sw_unifi_v(%d+)$")
        if vid_text then
            local vid = tonumber(vid_text)
            local sw_vid = before[key .. ".vlan"]
            local legacy_vid = legacy_sw_vlan_id(vid)
            local valid_sw_vid = valid_vid(vid) and vid ~= 1 and tostring(vid) == vid_text and
                                 (sw_vid == tostring(M.sw_vlan_id(vid)) or
                                  (legacy_vid and sw_vid == tostring(legacy_vid)))
            if not valid_sw_vid or
               kind ~= "switch_vlan" or before[key .. ".device"] ~= "switch0" or
               not lan_ports_only(before[key .. ".ports"]) then
                return false, "unexpected_managed_switch_vlan"
            end
            existing[#existing + 1] = "sw_unifi_v" .. vid_text
        elseif kind == "switch_vlan" and before[key .. ".device"] == "switch0" and key ~= lan and
               (desired[tonumber(before[key .. ".vlan"])] or desired[tonumber(before[key .. ".vid"])]) then
            return false, "unmanaged_switch_vlan_collision"
        end
    end
    table.sort(existing)

    local managed = {}
    for _, sec in ipairs(existing) do
        local vid = tonumber(sec:match("%d+$"))
        managed[vid] = true
    end

    local need_non_lan = false
    for _, vid in pairs(desired) do
        if vid ~= 1 then need_non_lan = true break end
    end
    local fw
    if need_non_lan then
        local fw_raw = checked(run_cmd, "uci show firewall")
        if not fw_raw then return false, "uci_firewall_show_failed" end
        fw = parse_uci_show(fw_raw)
    end

    for _, vid in pairs(desired) do
        if vid ~= 1 then
            local net_name = "unifi_v" .. vid
            local net = "network." .. net_name
            if before[net] ~= "interface" or before[net .. ".type"] ~= "bridge" or
               before[net .. ".proto"] ~= "static" or
               not is_valid_ipv4(before[net .. ".ipaddr"]) or
               not is_valid_ipv4(before[net .. ".netmask"]) then
                return false, "missing_vlan_bridge"
            end
            local rt = "network.rt_" .. net_name
            if before[rt] ~= "rule" or before[rt .. ".lookup"] ~= "1001" or
               not is_valid_cidr(before[rt .. ".src"]) then
                return false, "invalid_vlan_routing"
            end
            -- Reject a rule that GL kmwan's fwmark 0x8000 -> main rule at priority 6000
            -- (or the 800/9910 connected-subnet lookup) would short-circuit. Only
            -- enforced when the router already reports a priority, so legacy fixtures
            -- without one are still accepted.
            local rt_priority = before[rt .. ".priority"]
            if rt_priority ~= nil then
                local pnum = tonumber(rt_priority)
                if not pnum or pnum <= 800 or pnum >= 6000 then
                    return false, "invalid_vlan_routing_priority"
                end
            end
            local z = "firewall.zone_" .. net_name
            if fw[z] ~= "zone" or fw[z .. ".name"] ~= net_name or
               not list_has_token(fw[z .. ".network"], net_name) or
               fw[z .. ".input"] ~= "REJECT" or fw[z .. ".forward"] ~= "REJECT" then
                return false, "invalid_vlan_firewall_zone"
            end
            managed[vid] = true
        end
    end

    local restore, remove_if_present = {}, {}
    local function remember(key, expected)
        local value = before[key]
        if value and expected then
            if type(expected) == "table" then
                if not expected[value] then return false end
            elseif value ~= expected then
                return false
            end
        end
        if value then
            restore[#restore + 1] = "uci set " .. key .. "=" .. sh_quote(value)
        else
            remove_if_present[#remove_if_present + 1] = key
        end
        return true
    end

    remember(lan .. ".ports")
    for vid in pairs(managed) do
        local sec = "network.sw_unifi_v" .. vid
        local net = "network.unifi_v" .. vid
        for key in pairs(before) do
            local option = key:match("^" .. sec:gsub("%.", "%%.") .. "%.([^%.]+)$")
            if option and option ~= "device" and option ~= "vlan" and option ~= "ports" then
                return false, "unexpected_managed_switch_option"
            end
        end
        -- A stale or legacy section (e.g. v30=130) can carry either the current or legacy ifname.
        local allowed_ifnames = { ["eth0." .. M.sw_vlan_id(vid)] = true }
        local legacy_vid = legacy_sw_vlan_id(vid)
        if legacy_vid then allowed_ifnames["eth0." .. legacy_vid] = true end
        if not remember(net .. ".ifname", allowed_ifnames) then
            return false, "unexpected_vlan_ifname"
        end
        if before[sec] then
            remember(sec)
            remember(sec .. ".device")
            remember(sec .. ".vlan")
            remember(sec .. ".ports")
        else
            remember(sec)
        end
    end

    local cmds = M.build_uci_commands(plan, existing)
    local function run(command)
        return checked(run_cmd, "(" .. command .. ") >/dev/null") ~= nil
    end

    local function rollback(reason)
        -- If nothing was committed yet, reverting staged UCI changes is atomic and avoids reload.
        if reason == "uci_write_failed" and run("uci revert network") then
            return false, reason .. "_rolled_back"
        end
        local failed = false
        if reason ~= "network_reload_failed" then
            if not run("uci revert network") then failed = true end
        end
        for _, key in ipairs(remove_if_present) do
            -- Ignore a missing key, but track any failed deletion without aborting remaining restores.
            if not run("if uci -q get " .. key .. " >/dev/null; then uci -q delete " .. key .. "; fi") then
                failed = true
            end
        end
        for _, command in ipairs(restore) do
            if not run(command) then failed = true end
        end
        if not run("uci commit network") then failed = true end
        if not run("/etc/init.d/network reload") then failed = true end
        if failed then return false, reason .. "_rollback_failed" end
        return false, reason .. "_rolled_back"
    end

    for _, command in ipairs(cmds) do
        local deleted_key = command:match("^uci %-q delete (.+)$")
        if (not deleted_key or before[deleted_key]) and not run(command) then
            return rollback("uci_write_failed")
        end
    end
    if not run("uci commit network") then return rollback("uci_commit_failed") end
    if not run("/etc/init.d/network reload") then return rollback("network_reload_failed") end
    return true, string.format("p1=%d,p2=%d", plan.p1, plan.p2)
end

return M
