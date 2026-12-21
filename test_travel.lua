-- Synthetic fixtures only. No commands, sockets, device files or saved state.
local travel = dofile("travel.lua")
local count = 0
local function check(route, age, result, mode, uplink, vpn, controller, expected_age, wg_up)
    local t = travel.finish(travel.snapshot(route, "wgtest", age, wg_up), result)
    local expected = {
        mode = mode, uplink = uplink, vpn = vpn, controller = controller,
        internet = "unknown", handshake_age_s = expected_age,
    }
    for k, v in pairs(expected) do assert(t[k] == v, "missing or incorrect " .. k) end
    for k, v in pairs(t) do assert(expected[k] == v, "unexpected field or value") end
    count = count + 1
end

local direct = "192.0.2.1 dev eth0.2 src 192.0.2.2"
local tunnel = "192.0.2.1 from 198.51.100.2 dev wgtest table 1001"
local routed = "192.0.2.1 via 198.51.100.1 dev sta1 src 198.51.100.2"
local ok = {ok=true, status=200, action="noop", extra="discard"}
local u = "unknown"
check(nil, nil, {}, u, u, u, u)
check(direct, nil, ok, "home", "wan", u, "online")
check(tunnel, 0, ok, "travel", u, "up", "online", 0)
check(tunnel, 180, {ok=true,status=404}, "travel", u, "up", u, 180)
check(tunnel, 181, {err="connect:timeout"}, "travel", u, "degraded", "offline", 181)
check(tunnel, nil, {err="bind:local"}, "travel", u, u, u)
check(routed, nil, {err="connect:connection refused"}, u, "repeater", u, "offline")
check(routed:gsub("sta1","usb0"), nil, {status=302}, u, "usb", u, u)
check(direct, nil, {ok=true,status=200,action="empty_200"}, "home", "wan", u, u)
check(direct, nil, {ok=false,status=200,err="invalid_json"}, "home", "wan", u, u)
check(direct, nil, {ok=true,status=200,action="blocked"}, "home", "wan", u, u)
check(tunnel, nil, {ok=true,status=200,action="setparam"}, "travel", u, u, "online")
check("unreachable\n"..direct, nil, {err="other"}, u, u, u, u)
for _, bad in ipairs({-1, 0.5, 2147483648, math.huge, 0/0, "10", false, {}}) do
    check("192.0.2.1 dev other src 192.0.2.2", bad, {}, u, u, u, u)
end

-- Écart 2: wg_up fourth argument (100% backward compatible when nil).
-- wg_up == false is proof the tunnel is down: vpn="down", never a handshake age,
-- even if a stale age was supplied by the caller.
check(nil, nil, {}, u, u, "down", u, nil, false)
check(direct, nil, {}, "home", "wan", "down", u, nil, false)
check(tunnel, 18, {}, "travel", u, "down", u, nil, false)
-- wg_up == true keeps the age-based classification.
check(tunnel, 0, ok, "travel", u, "up", "online", 0, true)
check(tunnel, 18, ok, "travel", u, "up", "online", 18, true)
check(tunnel, 180, {ok=true,status=404}, "travel", u, "up", u, 180, true)
check(tunnel, 202, ok, "travel", u, "degraded", "online", 202, true)
check(direct, 18, ok, "home", "wan", "up", "online", 18, true)
-- wg_up == true without a handshake age stays honestly "unknown" (no proof).
check(tunnel, nil, ok, "travel", u, u, "online", nil, true)
check(direct, nil, ok, "home", "wan", u, "online", nil, true)
-- Invalid ages are still refused with wg_up == true.
for _, bad in ipairs({-1, 0.5, 2147483648, math.huge, 0/0, "10", false, {}}) do
    check(tunnel, bad, {}, "travel", u, u, u, nil, true)
end
-- Backward compatibility: 3-argument callers (wg_up == nil) are unchanged.
check(direct, 18, ok, "home", "wan", "up", "online", 18)
check(tunnel, 202, ok, "travel", u, "degraded", "online", 202)
check(tunnel, nil, ok, "travel", u, u, "online", nil)

print("OK - " .. count .. " passive travel cases, " .. _VERSION)
