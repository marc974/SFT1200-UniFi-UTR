-- Passive status only. Never return raw route lines, interface names or errors.
local M = {}
local uplinks = {
    ["eth0.2"] = "wan", sta1 = "repeater", usb0 = "usb",
}

function M.snapshot(route, wg_iface, age, wg_up)
    local t = {
        mode = "unknown", uplink = "unknown", internet = "unknown",
        vpn = "unknown", controller = "unknown",
    }
    local line = type(route) == "string" and route:match("^[^\r\n]*") or ""
    local dev = line:match("%sdev%s+(%S+)")
    if dev and dev == wg_iface then
        -- Logical transport only. The tunnel hides the physical uplink.
        t.mode = "travel"
    elseif uplinks[dev] then
        t.uplink = uplinks[dev]
        if line:match("%ssrc%s+%d+%.%d+%.%d+%.%d+") and not line:match("%svia%s+") then
            t.mode = "home"
        end
    end

    -- A down WireGuard interface is proof the tunnel is not carrying traffic:
    -- report it honestly as "down" and never claim a handshake age. When wg_up
    -- is nil (older callers) behaviour is unchanged, and wg_up == true without a
    -- handshake age stays "unknown" (no proof).
    if wg_up == false then
        t.vpn = "down"
    elseif type(age) == "number" and age >= 0 and age <= 2147483647 and age == math.floor(age) then
        -- Local diagnostic threshold, not a connection timeout. A stale
        -- handshake does not establish that a quiet tunnel has gone down.
        t.handshake_age_s = age
        t.vpn = age <= 180 and "up" or "degraded"
    end
    return t
end

function M.finish(t, result)
    -- A successful HTTP exchange alone may be a portal or an empty reply.
    if result.ok == true and result.status == 200
       and (result.action == "noop" or result.action == "setparam") then
        t.controller = "online"
    elseif result.err == "connect:connection refused" or result.err == "connect:timeout" then
        t.controller = "offline"
    end
    return t
end

return M
