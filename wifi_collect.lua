-- Wi-Fi VAP and client (sta_table) builder for UniFi inform payloads (Lua 5.1).
-- Pure functions: never invents channels, SSIDs, or clients.
local M = {}

local function num(s)
    if type(s) == "number" then return s end
    if type(s) == "string" and s:match("^%-?%d+$") then return tonumber(s) end
    return nil
end

local function byte_count(value)
    local n = num(value)
    if n and n >= 0 and n < math.huge and n == math.floor(n) then return n end
end

-- Parse `iw dev <ifname> station dump` output into per-MAC byte/retry/uptime stats.
function M.parse_iw_station_dump(text)
    local out = {}
    if type(text) ~= "string" or text == "" then return out end
    local cur = nil
    for line in text:gmatch("[^\n]+") do
        if line:match("^Station%f[%W]") then
            cur = nil
            local mac = line:match("^Station%s+(%S+)")
            if mac and mac:match("^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$") then
                cur = {}
                out[mac:lower()] = cur
            end
        elseif cur then
            local rx_b = line:match("^%s+rx bytes:%s+(%d+)%s*$")
            local tx_b = line:match("^%s+tx bytes:%s+(%d+)%s*$")
            local rx_p = line:match("^%s+rx packets:%s+(%d+)")
            local tx_p = line:match("^%s+tx packets:%s+(%d+)")
            local tx_r = line:match("^%s+tx retries:%s+(%d+)")
            local tx_f = line:match("^%s+tx failed:%s+(%d+)")
            local conn = line:match("^%s+connected time:%s+(%d+)")
            local inact = line:match("^%s+inactive time:%s+(%d+)")
            if rx_b then cur.rx_bytes = tonumber(rx_b) end
            if tx_b then cur.tx_bytes = tonumber(tx_b) end
            if rx_p then cur.rx_packets = tonumber(rx_p) end
            if tx_p then cur.tx_packets = tonumber(tx_p) end
            if tx_r then cur.tx_retries = tonumber(tx_r) end
            if tx_f then cur.tx_dropped = tonumber(tx_f) end
            if conn then cur.uptime = tonumber(conn) end
            if inact then cur.inactive_ms = tonumber(inact) end
        end
    end
    return out
end

-- Build UniFi vap_table[] from normalized VAP records (sourced from ubus + iwinfo + iw).
-- Each input item: { ifname, radio_name ("radio0"/"radio1"), radio ("ng"/"na"),
--   essid, bssid, channel, tx_power, assoclist = { [mac] = iwinfo_entry }, iw_stats = { [mac] = ... } }
function M.build_vap_table(vaps, wlan_id)
    local result = {}
    for _, v in ipairs(vaps or {}) do
        if type(v.ifname) == "string" and (v.radio == "ng" or v.radio == "na")
           and type(v.channel) == "number" and v.channel > 0 then
            local bssid = type(v.bssid) == "string" and v.bssid:lower() or ""
            local sta_table = {}
            local rx_bytes_sum, tx_bytes_sum = nil, nil
            local rx_pkts_sum, tx_pkts_sum = nil, nil
            local tx_ret_sum, tx_drop_sum = nil, nil
            local sig_sum, sig_cnt = 0, 0

            local iw_map = v.iw_stats or {}
            local macs = {}
            for mac in pairs(v.assoclist or {}) do macs[#macs + 1] = mac end
            table.sort(macs)

            for _, raw_mac in ipairs(macs) do
                local info = v.assoclist[raw_mac]
                local mac = raw_mac:lower()
                if type(info) == "table" and mac:match("^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$") then
                    local iws = iw_map[mac] or {}
                    local signal = num(info.signal)
                    local noise = num(info.noise)
                    -- Prefer iw independently per direction, including measured zero.
                    -- Leave missing counters nil instead of fabricating 0.
                    local rx_bytes = byte_count(iws.rx_bytes) or byte_count(info.rx_bytes)
                    local tx_bytes = byte_count(iws.tx_bytes) or byte_count(info.tx_bytes)
                    local rx_pkts = byte_count(iws.rx_packets) or byte_count(info.rx_packets)
                    local tx_pkts = byte_count(iws.tx_packets) or byte_count(info.tx_packets)
                    local tx_ret = byte_count(iws.tx_retries)
                    local tx_drop = byte_count(iws.tx_dropped)
                    local inactive_ms = num(iws.inactive_ms) or num(info.inactive) or 0
                    local is_vht = info.tx_vht == true or info.rx_vht == true
                    local is_ht = info.tx_ht == true or info.rx_ht == true
                    local nss = num(info.tx_nss) or num(info.rx_nss) or 1
                    if nss < 1 then nss = 1 end

                    local proto = (v.radio == "na") and (is_vht and "ac" or (is_ht and "na" or "a"))
                                                     or (is_ht and "ng" or "g")
                    local sta = {
                        active = true,
                        mac = mac,
                        ap_mac = bssid,
                        channel = v.channel,
                        radio = v.radio,
                        rx_rate = num(info.rx_rate) or 0,
                        tx_rate = num(info.tx_rate) or 0,
                        idletime = math.floor(inactive_ms / 1000),
                        nss = nss,
                        radio_proto = proto,
                        is_11n = is_ht or is_vht,
                        is_11ac = is_vht,
                    }
                    if rx_bytes ~= nil then
                        sta.rx_bytes = rx_bytes
                        rx_bytes_sum = (rx_bytes_sum or 0) + rx_bytes
                    end
                    if tx_bytes ~= nil then
                        sta.tx_bytes = tx_bytes
                        tx_bytes_sum = (tx_bytes_sum or 0) + tx_bytes
                    end
                    if rx_pkts ~= nil then
                        sta.rx_packets = rx_pkts
                        rx_pkts_sum = (rx_pkts_sum or 0) + rx_pkts
                    end
                    if tx_pkts ~= nil then
                        sta.tx_packets = tx_pkts
                        tx_pkts_sum = (tx_pkts_sum or 0) + tx_pkts
                    end
                    if tx_ret ~= nil then
                        tx_ret_sum = (tx_ret_sum or 0) + tx_ret
                    end
                    if tx_drop ~= nil then
                        tx_drop_sum = (tx_drop_sum or 0) + tx_drop
                    end
                    if signal then
                        sta.signal = signal
                        sta.rssi = signal
                        sig_sum = sig_sum + signal
                        sig_cnt = sig_cnt + 1
                    end
                    if noise then sta.noise = noise end
                    if num(iws.uptime) then sta.uptime = num(iws.uptime) end
                    if num(info.tx_mcs) and num(info.tx_mcs) >= 0 then sta.tx_mcs = num(info.tx_mcs) end
                    if num(info.rx_mcs) and num(info.rx_mcs) >= 0 then sta.rx_mcs = num(info.rx_mcs) end

                    sta_table[#sta_table + 1] = sta
                end
            end

            local entry = {
                name = v.ifname,
                essid = v.essid or "",
                radio = v.radio,
                radio_name = v.radio_name or (v.radio == "ng" and "radio0" or "radio1"),
                bssid = bssid,
                channel = v.channel,
                tx_power = num(v.tx_power) or 20,
                usage = "user",
                up = true,
                state = "RUN",
                is_guest = false,
                is_wep = false,
                disabled = false,
                num_sta = #sta_table,
                rx_bytes = rx_bytes_sum,
                tx_bytes = tx_bytes_sum,
                rx_packets = rx_pkts_sum,
                tx_packets = tx_pkts_sum,
                tx_retries = tx_ret_sum,
                tx_dropped = tx_drop_sum,
                sta_table = sta_table,
            }
            if sig_cnt > 0 then
                entry.avg_client_signal = math.floor(sig_sum / sig_cnt + 0.5)
            end
            local resolved_id = nil
            if type(wlan_id) == "table" then
                resolved_id = wlan_id[v.essid or ""] or wlan_id._default
            elseif type(wlan_id) == "string" and wlan_id ~= "" then
                resolved_id = wlan_id
            end
            if type(resolved_id) == "string" and resolved_id ~= "" then
                entry.id = resolved_id
                entry.wlanconf_id = resolved_id
            end
            result[#result + 1] = entry
        end
    end
    return result
end

return M
