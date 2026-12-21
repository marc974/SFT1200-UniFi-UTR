-- Wired LAN client and port_table[] builder for UniFi inform payloads (Lua 5.1).
-- U7IW port layout:
--   Port 1 (PoE Out + Data) -> Opal LAN 1 (swport 1, configurable Native VLAN)
--   Port 2 (Data)           -> Opal LAN 2 (swport 2, configurable Native VLAN)
--   Port 3 (PoE In + Data)  -> Opal WAN   (swport 0, is_uplink = true, NO mac_table)
local M = {}

local function is_unicast_mac(mac)
    if type(mac) ~= "string" then return false end
    local m = mac:lower():match("^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$")
    if not m or m == "00:00:00:00:00:00" then return false end
    return tonumber(m:sub(1, 2), 16) % 2 == 0
end

local function scan_arp(text, first_name, first, second_name, second)
    if type(text) ~= "string" then return end
    for line in text:gmatch("[^\n]+") do
        local ip, flags, mac, dev = line:match("^(%d+%.%d+%.%d+%.%d+)%s+%S+%s+(%S+)%s+(%S+)%s+%S+%s+(%S+)")
        local out
        if dev == first_name then
            out = first
        elseif dev == second_name then
            out = second
        end
        if out and flags == "0x2" and is_unicast_mac(mac) then
            out[mac:lower()] = ip
        end
    end
end

-- Parse /proc/net/arp -> { [mac] = ip } for active entries on target device (default "br-lan")
function M.parse_arp(text, dev_name)
    local out = {}
    scan_arp(text, dev_name or "br-lan", out)
    return out
end

-- Parse /tmp/dhcp.leases -> { [mac] = { ip = ..., hostname = ... } }
function M.parse_dhcp_leases(text)
    local out = {}
    if type(text) ~= "string" then return out end
    for line in text:gmatch("[^\n]+") do
        local _, mac, ip, host = line:match("^(%d+)%s+(%S+)%s+(%S+)%s+(%S+)")
        if mac and is_unicast_mac(mac) then
            local clean_host = (host and host ~= "*" and host ~= "") and host or nil
            out[mac:lower()] = { ip = ip, hostname = clean_host }
        end
    end
    return out
end

-- Parse `swconfig dev switch0 show` -> { [port_num] = { up = bool, speed = num, full_duplex = bool } }
function M.parse_swconfig(text)
    local out = {}
    if type(text) ~= "string" then return out end
    for line in text:gmatch("[^\n]+") do
        local p, state = line:match("link:%s*port:(%d+)%s+link:(%a+)")
        if p then
            local idx = tonumber(p)
            local up = (state == "up")
            local spd = tonumber(line:match("speed:(%d+)baseT")) or (up and 1000 or 0)
            local fd = line:find("full%-duplex") ~= nil
            out[idx] = { up = up, speed = up and spd or 0, full_duplex = up and fd }
        end
    end
    return out
end

local function bridge_for_vid(vid)
    if not vid or vid == 1 then return "br-lan" end
    return "br-unifi_v" .. tostring(vid)
end

local function build_mac_table(arp_map, lease_map, exclude, vid)
    local wired = {}
    for mac in pairs(arp_map) do
        if not exclude[mac] then wired[#wired + 1] = mac end
    end
    table.sort(wired)
    local mac_table = {}
    for _, mac in ipairs(wired) do
        local lease = lease_map[mac]
        local entry = {
            mac = mac,
            ip = arp_map[mac],
            age = 0,
            uptime = 60,
        }
        if lease and lease.hostname then entry.hostname = lease.hostname end
        if vid and vid ~= 1 then entry.vlan = vid end
        mac_table[#mac_table + 1] = entry
    end
    return mac_table
end

function M.build_port_table(opts)
    opts = opts or {}
    local lease_map = M.parse_dhcp_leases(opts.leases_text)
    local sw = M.parse_swconfig(opts.swconfig_text)
    local exclude = {}
    for m in pairs(opts.self_macs or {}) do exclude[m:lower()] = true end
    for m in pairs(opts.wireless_macs or {}) do exclude[m:lower()] = true end

    local plan = opts.port_plan or { p1 = 1, p2 = 1 }
    local p1_vid = plan.p1 or 1
    local p2_vid = plan.p2 or 1

    -- Physical switch0 ports on GL-SFT1200: 0 = WAN, 1 = LAN 1, 2 = LAN 2
    local wan_sw = sw[0] or { up = false, speed = 0, full_duplex = false }
    local lan1_sw = sw[1] or { up = false, speed = 0, full_duplex = false }
    local lan2_sw = sw[2] or { up = false, speed = 0, full_duplex = false }

    local p1_macs, p2_macs
    if p1_vid ~= p2_vid then
        -- Partition the ARP snapshot once when both ports are active.
        local p1_arp, p2_arp
        if lan1_sw.up and lan2_sw.up then
            p1_arp, p2_arp = {}, {}
            scan_arp(opts.arp_text, bridge_for_vid(p1_vid), p1_arp, bridge_for_vid(p2_vid), p2_arp)
        elseif lan1_sw.up then
            p1_arp = M.parse_arp(opts.arp_text, bridge_for_vid(p1_vid))
        elseif lan2_sw.up then
            p2_arp = M.parse_arp(opts.arp_text, bridge_for_vid(p2_vid))
        end
        p1_macs = p1_arp and build_mac_table(p1_arp, lease_map, exclude, p1_vid) or {}
        p2_macs = p2_arp and build_mac_table(p2_arp, lease_map, exclude, p2_vid) or {}
    else
        -- Shared bridge: attach clients to the physically active port (avoid duplicate reporting)
        local arp = M.parse_arp(opts.arp_text, bridge_for_vid(p1_vid))
        local shared = build_mac_table(arp, lease_map, exclude, p1_vid)
        if lan1_sw.up and not lan2_sw.up then
            p1_macs, p2_macs = shared, {}
        else
            p1_macs, p2_macs = {}, shared
        end
    end

    local wan_if = opts.wan_traffic or {}
    -- eth0.1 aggregates both LAN ports. No per-port byte source is available.

    local port_table = {
        {
            port_idx = 1,
            name = "Port 1",
            media = "GE",
            up = lan1_sw.up,
            enable = true,
            is_uplink = false,
            speed = lan1_sw.speed,
            full_duplex = lan1_sw.full_duplex,
            speed_caps = 1048623,
            port_poe = false,
            poe_caps = 0,
            mac_table = p1_macs,
        },
        {
            port_idx = 2,
            name = "Port 2",
            media = "GE",
            up = lan2_sw.up,
            enable = true,
            is_uplink = false,
            speed = lan2_sw.speed,
            full_duplex = lan2_sw.full_duplex,
            speed_caps = 1048623,
            port_poe = false,
            poe_caps = 0,
            mac_table = p2_macs,
        },
        {
            port_idx = 3,
            name = "Port 3",
            media = "GE",
            up = wan_sw.up,
            enable = true,
            is_uplink = true,
            speed = wan_sw.speed,
            full_duplex = wan_sw.full_duplex,
            speed_caps = 1048623,
            port_poe = false,
            poe_caps = 0,
            rx_bytes = wan_if.rx_bytes,
            tx_bytes = wan_if.tx_bytes,
        },
    }
    return port_table, (#p1_macs + #p2_macs)
end

return M
