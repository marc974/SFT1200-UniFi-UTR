module("luci.controller.opal_unifi", package.seeall)

function index()
	if not nixio.fs.access("/etc/config/opal_unifi") then
		return
	end

	entry({"admin", "services", "opal_unifi"}, firstchild(), _("UniFi UTR"), 60).dependent = false
	entry({"admin", "services", "opal_unifi", "status"}, template("opal_unifi/status"), _("Overview"), 1)
	entry({"admin", "services", "opal_unifi", "settings"}, cbi("opal_unifi"), _("Settings"), 2)
	entry({"admin", "services", "opal_unifi", "json_status"}, call("action_status")).leaf = true
	entry({"admin", "services", "opal_unifi", "control"}, post("action_control")).leaf = true
end

function action_status()
	local sys = require "luci.sys"
	local fs = require "nixio.fs"
	local http = require "luci.http"
	local json = require "luci.jsonc"

	local pid = (sys.exec("pgrep -f '/usr/lib/opal-unifi/opal_run.lua' 2>/dev/null") or ""):match("(%d+)")
	local raw = fs.readfile("/tmp/opal-unifi-status.json")
	local st = raw and json.parse(raw) or {}
	local logs = sys.exec("logread | grep -E 'TICK=|WAIT_ROUTE=|STATE_|opal-unifi' | tail -n 25 2>/dev/null") or ""

	http.prepare_content("application/json")
	http.write_json({
		running = pid ~= nil,
		pid = pid,
		state_present = fs.access("/etc/opal-unifi/state.json") == true,
		status = st,
		logs = logs,
	})
end

function action_control()
	local sys = require "luci.sys"
	local http = require "luci.http"
	local act = http.formvalue("act")
	if act == "start" or act == "stop" or act == "restart" then
		sys.call("/etc/init.d/opal-unifi " .. act .. " >/dev/null 2>&1")
	end
	http.prepare_content("application/json")
	http.write_json({ ok = true, act = act })
end
