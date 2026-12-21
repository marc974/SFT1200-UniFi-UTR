local m, s, o

m = Map("opal_unifi", translate("UniFi UTR Agent"),
	translate("Connects GL.iNet Opal to a UniFi Network controller (Direct LAN or automatic WireGuard tunnel) while blocking destructive controller pushes."))

s = m:section(NamedSection, "main", "agent", translate("General Settings"))
s.addremove = false

o = s:option(Flag, "enabled", translate("Enable Service"))
o.rmempty = false

o = s:option(ListValue, "profile", translate("UniFi Device Profile"))
o:value("U7IW", "U7IW — UniFi AC In-Wall (Wi-Fi 5, 2 LAN — Recommended)")
o:value("U7HD", "U7HD — UniFi AC HD (Wi-Fi 5, 2 RJ45)")
o:value("U6IW", "U6IW — UniFi 6 In-Wall (Fallback)")
o.default = "U7IW"

o = s:option(Value, "controller_ip", translate("Controller IP"))
o.datatype = "ip4addr"
o.default = "10.0.0.1"

o = s:option(Value, "controller_port", translate("Inform Port"))
o.datatype = "port"
o.default = "8080"

o = s:option(Value, "hostname", translate("Reported Hostname"))
o.default = "Opal-UTR"

o = s:option(ListValue, "transport_mode", translate("Transport Mode"))
o:value("auto", translate("Auto (Direct LAN at home, WireGuard when travelling)"))
o:value("wg", translate("WireGuard Tunnel Only"))
o:value("lan", translate("Direct LAN Only"))
o.default = "auto"

o = s:option(Value, "wg_iface", translate("WireGuard Interface"))
o.default = "wgclient1"

o = s:option(Value, "wlan_id", translate("Site WLAN ID (read-only telemetry)"))
o.optional = true

o = s:option(Flag, "wifi_sync", translate("Auto-sync Wi-Fi SSIDs & VLAN segmentation from UniFi"))
o.rmempty = false

return m
