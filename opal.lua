-- Lua 5.1. Construction locale uniquement. Aucun transport ni traitement de commandes.
local M = {}

local function number(s)
    if type(s) == "string" and s:match("^%d+$") then
        local n = tonumber(s)
        if n <= 9007199254740991 then return n end
    end
end

local function cpu(line)
    local values = {}
    for x in (line:match("^cpu[ \t]+([^\n]+)") or ""):gmatch("%S+") do
        local n = number(x)
        if not n then return end
        values[#values+1] = n
        if #values == 8 then return values end -- exclure guest, déjà compté
    end
end

local function usage(a,b)
    a,b = cpu(a),cpu(b)
    if not a or not b then return end
    local total,idle = 0,0
    for i=1,8 do
        local delta = b[i]-a[i]
        if delta < 0 then return end
        total = total+delta
        if i==4 or i==5 then idle=idle+delta end
    end
    if total>0 and total<=90071992547409 then return tostring(math.floor(100*(total-idle)/total+0.5)) end
end

local function traffic(dev)
    local result = {}
    for line in dev:gmatch("[^\n]+") do
        local name,data = line:match("^%s*([^%s:]+):%s*(.*)")
        if name=="eth0.1" or name=="eth0.2" then
            local fields = {}
            for x in data:gmatch("%S+") do
                if not number(x) then fields = {} break end
                fields[#fields+1]=x
            end
            local rx,tx = number(fields[1]),number(fields[9])
            if rx and tx then result[name]={rx_bytes=rx,tx_bytes=tx} end
        end
    end
    return result
end

-- Local counters are independent of the controller route and transport.
function M.measure(s)
    local p = {}
    local stats = {cpu=usage(s.before,s.after)}
    p.uptime = number(s.uptime:match("^(%d+)%.%d+%s"))
    if p.uptime then stats.uptime=tostring(p.uptime) end
    local mem = "\n"..s.mem.."\n"
    local total = number(mem:match("\nMemTotal:%s+(%d+) kB%s*\n"))
    local free = number(mem:match("\nMemFree:%s+(%d+) kB%s*\n"))
    local available = number(mem:match("\nMemAvailable:%s+(%d+) kB%s*\n"))
    if available and total and available <= total then free = available end
    if total and total>0 and total<=8796093022207 and free and free<=total then
        p.mem_total,p.mem_used=total*1024,(total-free)*1024
        stats.mem=tostring(math.floor(100*(total-free)/total+0.5))
    end
    if next(stats) then p["system-stats"]=stats end
    local radios={}
    for _,r in ipairs(s.radios or {}) do
        local ch = r.channel
        if type(ch)=="number" and ch%1==0 and
            ((r.name=="radio0" and ch>=1 and ch<=14) or
             (r.name=="radio1" and ch>=32 and ch<=177)) then
            radios[#radios+1]={name=r.name,radio=r.name=="radio0" and "ng" or "na",channel=ch}
        end
    end
    if #radios>0 then p.radio_table=radios end
    return p, traffic(s.dev)
end

function M.preview(s)
    assert(s.board=="GL-SFT1200" and s.bridge, "modele ou bridge non confirme")
    local route = (s.route:match("^[^\n]*") or "").." "
    assert(route:match("^10%.0%.0%.1%s") and route:find(" dev eth0.2 ",1,true), "route WAN")
    local ip = route:match(" src (10%.0%.0%.%d+) ")
    local host = ip and number(ip:match("%d+$"))
    assert(host and host>1 and host<255, "source WAN")
    local mac = s.mac:lower():match("^(%x%x:%x%x:%x%x:%x%x:%x%x:%x%x)%s*$")
    assert(mac and mac~="00:00:00:00:00:00" and tonumber(mac:sub(1,2),16)%2==0,"MAC WAN")
    local p = {model="UTREA06",platform="UTREA06",version="6.6.123.15592",
        required_version="6.0.0",bootrom_version="",default=true,state=0,
        ip=ip,mac=mac,serial=mac:gsub(":",""),inform_url="http://10.0.0.1:8080/inform"}
    local measured, counters = M.measure(s)
    for k,v in pairs(measured) do p[k]=v end
    return {mode="preview-only",inform=p,traffic=counters}
end
return M
