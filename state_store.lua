-- Atomic JSON state persistence for ephemeral /tmp runs (Lua 5.1).
-- Never prints or logs authkey. Caller must ensure directory uses umask 077.
local M = {}

local function is_hex32(s)
    return type(s) == "string" and #s == 32 and s:match("^[0-9a-fA-F]+$") ~= nil
end

local function is_hex_id(s)
    return type(s) == "string" and #s >= 8 and #s <= 64 and s:match("^[0-9a-fA-F%-]+$") ~= nil
end

function M.save(path, st, json_encode)
    assert(type(path) == "string" and path ~= "", "state_store: path required")
    assert(type(st) == "table", "state_store: state table required")
    assert(json_encode ~= nil, "state_store: json_encode required")

    local snapshot = {
        profile = st.profile_name,
        mac = st.mac,
        adopted = st.adopted == true,
        authkey = st.authkey,
        use_gcm = st.use_gcm == true,
        cfgversion = st.cfgversion or "",
        interval = st.interval or 10,
        wlan_id = st.wlan_id,
        wlan_id_map = st.wlan_id_map,
        wifi_sig = st.wifi_sig,
        port_sig = st.port_sig,
        port_plan = st.port_plan,
    }

    local tmp = path .. ".tmp"
    local f, err = io.open(tmp, "wb")
    if not f then return false, "open:" .. tostring(err) end
    local ok_w, err_w = f:write(json_encode(snapshot))
    local ok_c, err_c = f:close()
    if not ok_w then
        os.remove(tmp)
        return false, "write:" .. tostring(err_w)
    end
    if not ok_c then
        os.remove(tmp)
        return false, "close:" .. tostring(err_c)
    end
    if package.config:sub(1, 1) == "/" then
        if not tmp:match("^[%w%._/%-]+$") then
            os.remove(tmp)
            return false, "chmod:unsafe_path"
        end
        local rc = os.execute("chmod 600 '" .. tmp .. "' 2>/dev/null")
        if rc ~= 0 and rc ~= true then
            os.remove(tmp)
            return false, "chmod:" .. tostring(rc)
        end
    end
    local ok_r, err_r = os.rename(tmp, path)
    if not ok_r then
        os.remove(tmp)
        return false, "rename:" .. tostring(err_r)
    end
    return true
end

function M.load(path, json_decode)
    if type(path) ~= "string" or path == "" then return nil end
    local f = io.open(path, "rb")
    if not f then return nil end
    local raw = f:read("*a")
    f:close()
    if not raw or raw == "" then return nil end

    local ok, data = pcall(json_decode, raw)
    if not ok or type(data) ~= "table" then return nil end

    local out = {}
    if type(data.profile) == "string" then out.profile = data.profile end
    if type(data.mac) == "string" then out.mac = data.mac:lower() end
    if type(data.adopted) == "boolean" then out.adopted = data.adopted end
    if is_hex32(data.authkey) then out.authkey = data.authkey:lower() end
    if type(data.use_gcm) == "boolean" then out.use_gcm = data.use_gcm end
    if type(data.cfgversion) == "string" and data.cfgversion:match("^[%w%._%-]*$") then
        out.cfgversion = data.cfgversion
    end
    if type(data.interval) == "number" and data.interval % 1 == 0
       and data.interval >= 5 and data.interval <= 300 then
        out.interval = data.interval
    end
    if is_hex_id(data.wlan_id) then out.wlan_id = data.wlan_id:lower() end
    if type(data.wlan_id_map) == "table" then
        local m = {}
        for k, v in pairs(data.wlan_id_map) do
            if type(k) == "string" and is_hex_id(v) then m[k] = v:lower() end
        end
        out.wlan_id_map = m
    end
    if type(data.wifi_sig) == "string" and data.wifi_sig:match("^[0-9a-fA-F]*$") then
        out.wifi_sig = data.wifi_sig
    end
    if type(data.port_sig) == "string" and data.port_sig:match("^[p0-9=|:,-]*$") then
        out.port_sig = data.port_sig
    end
    if type(data.port_plan) == "table" and type(data.port_plan.p1) == "number" and type(data.port_plan.p2) == "number" then
        out.port_plan = {
            p1 = data.port_plan.p1,
            p2 = data.port_plan.p2,
            t1 = type(data.port_plan.t1) == "table" and data.port_plan.t1 or {},
            t2 = type(data.port_plan.t2) == "table" and data.port_plan.t2 or {},
        }
    end
    return out
end

return M
