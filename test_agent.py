"""Offline tests for crypto_pure.lua and agent.lua (no network, no controller)."""
import ast
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.padding import PKCS7

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / ".deps"))
from lupa.lua51 import LuaRuntime, LuaError


def lua_to_py(v):
    if isinstance(v, bytes):
        return v.decode("utf8")
    if isinstance(v, (int, float, bool)) or v is None:
        return v
    # Lua table -> list if consecutive 1..n keys, else dict
    items = list(v.items())
    if not items:
        return {}
    keys = [k for k, _ in items]
    if all(isinstance(k, int) for k in keys) and sorted(keys) == list(range(1, len(keys) + 1)):
        return [lua_to_py(v[i]) for i in range(1, len(keys) + 1)]
    return {lua_to_py(k): lua_to_py(val) for k, val in items}


def py_to_lua(lua, v):
    if isinstance(v, str):
        return v.encode("utf8")
    if isinstance(v, list):
        return lua.table(*[py_to_lua(lua, x) for x in v])
    if isinstance(v, dict):
        return lua.table_from({py_to_lua(lua, k): py_to_lua(lua, val) for k, val in v.items()})
    return v


def make_runtime():
    lua = LuaRuntime(encoding=None, unpack_returned_tuples=True)
    crypto = lua.execute((ROOT / "crypto_pure.lua").read_bytes().replace(b"\r\n", b"\n"))
    agent_mod = lua.execute((ROOT / "agent.lua").read_bytes().replace(b"\r\n", b"\n"))
    inflate_mod = lua.execute((ROOT / "refs/openUF/openuf/inflate.lua").read_bytes().replace(b"\r\n", b"\n"))
    return lua, crypto, agent_mod, inflate_mod


def encode_controller_reply(obj, key_hex, mac_hex, *, use_gcm=False, compress=False, encrypted=True):
    raw = json.dumps(obj, separators=(",", ":")).encode("utf8")
    flags = (0x01 if encrypted else 0x00) | (0x02 if compress else 0x00) | (0x08 if use_gcm else 0x00)
    if compress:
        raw = zlib.compress(raw)
    iv = os.urandom(16)
    key = bytes.fromhex(key_hex)
    mac_bin = bytes.fromhex(mac_hex.replace(":", ""))
    prefix = struct.pack(">4sI6sH16sI", b"TNBU", 1, mac_bin, flags, iv, 1)
    if not encrypted:
        return prefix + struct.pack(">I", len(raw)) + raw
    if use_gcm:
        aad = prefix + struct.pack(">I", len(raw) + 16)
        ct_tag = AESGCM(key).encrypt(iv, raw, aad)
        return aad + ct_tag
    pad = PKCS7(128).padder()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ct = enc.update(pad.update(raw) + pad.finalize()) + enc.finalize()
    return prefix + struct.pack(">I", len(ct)) + ct


class TestCryptoPure(unittest.TestCase):
    def setUp(self):
        self.lua, self.crypto, _, self.inflate = make_runtime()

    def test_cbc_matches_cryptography(self):
        for msg in (b"", b"a", b"0123456789abcdef", b'{"_type":"noop","interval":10}' * 5):
            key = os.urandom(16)
            iv = os.urandom(16)
            pad = PKCS7(128).padder()
            enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
            expected = enc.update(pad.update(msg) + pad.finalize()) + enc.finalize()

            actual = self.crypto[b"cbc_encrypt"](key, iv, msg)
            self.assertEqual(actual, expected)
            self.assertEqual(self.crypto[b"cbc_decrypt"](key, iv, actual), msg)

    def test_gcm_12b_and_16b_iv_matches_cryptography(self):
        for iv_len in (12, 16):
            for msg in (b"", b"hello", b'{"_type":"state","model":"U7IW"}' * 4):
                key = os.urandom(16)
                iv = os.urandom(iv_len)
                aad = os.urandom(40)  # TNBU 40-byte header
                expected = AESGCM(key).encrypt(iv, msg, aad)
                exp_ct, exp_tag = expected[:-16], expected[-16:]

                ct, tag = self.crypto[b"gcm_encrypt"](key, iv, msg, aad)
                self.assertEqual(ct, exp_ct)
                self.assertEqual(tag, exp_tag)
                self.assertEqual(self.crypto[b"gcm_decrypt"](key, iv, ct, tag, aad), msg)

                # Tampered tag or AAD must raise
                bad_tag = bytes([tag[0] ^ 1]) + tag[1:]
                with self.assertRaises(LuaError):
                    self.crypto[b"gcm_decrypt"](key, iv, ct, bad_tag, aad)
                bad_aad = bytes([aad[0] ^ 1]) + aad[1:]
                with self.assertRaises(LuaError):
                    self.crypto[b"gcm_decrypt"](key, iv, ct, tag, bad_aad)

    def test_tnbu_roundtrip_and_refusals(self):
        key_hex = os.urandom(16).hex()
        mac = "02:00:00:00:00:aa"
        for use_gcm in (False, True):
            st = py_to_lua(self.lua, {"authkey": key_hex, "mac": mac, "use_gcm": use_gcm})
            pkt = self.crypto[b"tnbu_encode"](b'{"_type":"state"}', st, os.urandom(16))
            plain, _ = self.crypto[b"tnbu_decode"](pkt, st, self.inflate[b"zlib_decompress"])
            self.assertEqual(plain, b'{"_type":"state"}')

            # Compressed controller reply (as real controller sends for setparam)
            reply = encode_controller_reply({"_type": "setparam", "cfgversion": "abc123"},
                                            key_hex, mac, use_gcm=use_gcm, compress=True)
            dec, _ = self.crypto[b"tnbu_decode"](reply, st, self.inflate[b"zlib_decompress"])
            self.assertEqual(json.loads(dec), {"_type": "setparam", "cfgversion": "abc123"})

        # Unencrypted response must be refused
        st = py_to_lua(self.lua, {"authkey": key_hex, "mac": mac, "use_gcm": False})
        unenc = encode_controller_reply({"_type": "noop"}, key_hex, mac, encrypted=False)
        with self.assertRaises(LuaError):
            self.crypto[b"tnbu_decode"](unenc, st, self.inflate[b"zlib_decompress"])


class TestProcSampleGuard(unittest.TestCase):
    """Exercise the real opal_run.lua guard with mocked filesystem/commands only."""

    HARNESS = b"""
        local root, meminfo, uptime_text, stat_before, stat_after = ...
        local files = {
            ["/tmp/sysinfo/model"] = "GL.iNet GL-SFT1200 Opal",
            ["/sys/class/net/br-lan/address"] = "02:00:00:00:01:01\\n",
            ["/sys/class/net/eth0.2/address"] = "02:00:00:00:01:02\\n",
            ["/proc/meminfo"] = meminfo,
            ["/proc/uptime"] = uptime_text,
            ["/proc/net/dev"] = "eth0.1: 10 0 0 0 0 0 0 0 20\\neth0.2: 30 0 0 0 0 0 0 0 40\\n",
            ["/proc/net/arp"] = "",
            ["/tmp/dhcp.leases"] = "",
        }
        local commands = {
            ["test -d /sys/class/net/br-lan/brif/eth0.1 && echo yes"] = "yes\\n",
            ["ip -4 route get 10.0.0.1 2>/dev/null"] = "10.0.0.1 dev eth0.2 src 10.0.0.50 \\n",
            ["ip -4 addr show dev wgclient1 2>/dev/null"] = "",
            ["ubus call network.wireless status 2>/dev/null"] = "",
            ["swconfig dev switch0 show 2>/dev/null"] = "",
        }
        local slept = false
        local function stream(data)
            return {
                read = function() return data end,
                close = function() return true end,
            }
        end
        local io_mock = {
            stdout = { write = function() return true end, flush = function() return true end },
            open = function(path, mode)
                if path == "/proc/stat" then
                    return stream(slept and stat_after or stat_before)
                end
                if files[path] then return stream(files[path]) end
                return nil
            end,
            popen = function(cmd, mode)
                local out = commands[cmd]
                if out then return stream(out) end
                return stream("")
            end,
        }
        local function require_mock(name)
            if name == "socket" then
                return {
                    sleep = function() slept = true end,
                    tcp = function() error("network_forbidden") end,
                }
            elseif name == "cjson" then
                return {
                    decode = function() return {} end,
                    encode = function() return "{}" end,
                }
            end
            error("module not found: " .. tostring(name))
        end
        local real_dofile = dofile
        local function dofile_mock(path)
            if path:match("/inflate%.lua$") then
                return real_dofile(root .. "/refs/openUF/openuf/inflate.lua")
            end
            return real_dofile(path)
        end
        local env = {
            arg = { [0] = root .. "/opal_run.lua" },
            io = io_mock,
            require = require_mock,
            dofile = dofile_mock,
        }
        setmetatable(env, { __index = _G })
        local chunk = assert(loadfile(root .. "/opal_run.lua"))
        setfenv(chunk, env)
        local ok, err = pcall(chunk)
        if ok then return "completed", "" end
        return "error", tostring(err)
    """
    STAT_BEFORE = "cpu 1 0 2 3 0 0 0 0 0 0\n"
    STAT_AFTER = "cpu 2 0 3 8 1 0 0 0 1 0\n"
    MEMINFO = "MemTotal: 128000 kB\nMemFree: 32000 kB\n"
    UPTIME = "1234.70 22.1"

    def run_opal_run(self, *, meminfo=MEMINFO, uptime=UPTIME,
                     stat_before=STAT_BEFORE, stat_after=STAT_AFTER):
        lua = LuaRuntime(encoding=None, unpack_returned_tuples=True)
        status, err = lua.execute(
            self.HARNESS,
            ROOT.as_posix().encode("utf8"),
            meminfo.encode("utf8"),
            uptime.encode("utf8"),
            stat_before.encode("utf8"),
            stat_after.encode("utf8"),
        )
        if isinstance(status, bytes):
            status = status.decode("utf8")
        if isinstance(err, bytes):
            err = err.decode("utf8")
        return status, err

    def test_complete_sample_reaches_network_transport(self):
        status, err = self.run_opal_run()
        self.assertEqual(status, "error")
        self.assertIn("network_forbidden", err)
        self.assertNotIn("incomplete_proc_sample", err)

    def test_incomplete_proc_sample_is_refused(self):
        cases = {
            "missing_mem_counters": {"meminfo": "MemTotal: 128000 kB\n"},
            "missing_cpu_delta": {"stat_after": self.STAT_BEFORE},
            "missing_uptime": {"uptime": "?"},
        }
        for name, overrides in cases.items():
            with self.subTest(case=name):
                status, err = self.run_opal_run(**overrides)
                self.assertEqual(status, "error")
                self.assertIn("incomplete_proc_sample", err)
                self.assertNotIn("network_forbidden", err)


class TestAgent(unittest.TestCase):
    def setUp(self):
        self.lua, self.crypto, self.agent_mod, self.inflate = make_runtime()
        self.mac = "02:00:00:00:00:bb"
        self.url = "http://192.0.2.1:8080/inform"

    def make_agent(self, profile="U7IW"):
        opts = self.lua.table_from({
            b"profile": profile.encode(),
            b"mac": self.mac.encode(),
            b"ip": b"192.0.2.10",
            b"hostname": b"Opal-UTR-Test",
            b"inform_url": self.url.encode(),
            b"crypto": self.crypto,
            b"json_encode": lambda t: json.dumps(lua_to_py(t), separators=(",", ":")).encode("utf8"),
            b"json_decode": lambda s: py_to_lua(self.lua, json.loads(s.decode("utf8"))),
            b"inflate_fn": self.inflate[b"zlib_decompress"],
            b"iv_fn": lambda: os.urandom(16),
        })
        return self.agent_mod[b"new"](opts)

    def test_default_profile_is_u7iw(self):
        ag = self.make_agent()
        pkt, raw_json = ag[b"encode_inform"](py_to_lua(self.lua, {"uptime": 100}))
        payload = json.loads(raw_json.decode("utf8"))
        self.assertEqual(payload["model"], "U7IW")
        self.assertEqual(payload["platform"], "U7IW")
        self.assertEqual(payload["version"], "6.8.2.15592")
        self.assertTrue(payload["default"])
        self.assertEqual(payload["state"], 0)
        self.assertEqual(payload["if_table"], [])

    def test_payload_uses_measured_cpu_and_memory(self):
        ag = self.make_agent("U7IW")
        _, raw_json = ag[b"encode_inform"](py_to_lua(self.lua, {
            "uptime": 100,
            "cpu": 25,
            "mem_total": 128000000,
            "mem_used": 96000000,
            "mem_buffer": 4096,
        }))
        payload = json.loads(raw_json.decode("utf8"))
        self.assertEqual(payload["mem_total"], 128000000)
        self.assertEqual(payload["mem_used"], 96000000)
        self.assertEqual(payload["sys_stats"], {
            "mem_total": 128000000,
            "mem_used": 96000000,
            "mem_buffer": 4096,
        })
        self.assertEqual(payload["system-stats"], {
            "cpu": "25",
            "mem": "75",
            "uptime": "100",
        })

    def test_payload_omits_unmeasured_memory_and_cpu(self):
        ag = self.make_agent("U7IW")
        _, raw_json = ag[b"encode_inform"](py_to_lua(self.lua, {"uptime": 100}))
        raw_text = raw_json.decode("utf8")
        payload = json.loads(raw_text)
        for field in ("mem_total", "mem_used", "sys_stats"):
            self.assertNotIn(field, payload)
        self.assertEqual(payload["system-stats"], {"uptime": "100"})
        self.assertNotIn("120000000", raw_text)
        self.assertNotIn("60000000", raw_text)

    def test_payload_omits_only_missing_telemetry_fields(self):
        cases = (
            {
                "tel": {"uptime": 100, "cpu": 25},
                "stats": {"cpu": "25", "uptime": "100"},
                "absent_stats": ("mem",),
                "present_top": (),
                "absent_top": ("mem_total", "mem_used", "sys_stats"),
            },
            {
                "tel": {"uptime": 100, "mem_total": 128000000, "mem_used": 96000000},
                "stats": {"mem": "75", "uptime": "100"},
                "absent_stats": ("cpu",),
                "present_top": ("mem_total", "mem_used", "sys_stats"),
                "absent_top": (),
            },
        )
        for case in cases:
            with self.subTest(keys=sorted(case["tel"])):
                ag = self.make_agent("U7IW")
                _, raw_json = ag[b"encode_inform"](py_to_lua(self.lua, case["tel"]))
                payload = json.loads(raw_json.decode("utf8"))
                self.assertEqual(payload["system-stats"], case["stats"])
                for field in case["absent_stats"]:
                    self.assertNotIn(field, payload["system-stats"])
                for field in case["present_top"]:
                    self.assertIn(field, payload)
                for field in case["absent_top"]:
                    self.assertNotIn(field, payload)
                if "mem_total" in case["tel"]:
                    self.assertEqual(payload["sys_stats"], {
                        "mem_total": 128000000,
                        "mem_used": 96000000,
                    })

    def test_full_adoption_gcm_and_strict_filter(self):
        ag = self.make_agent("U7IW")
        default_key = ag[b"state"][b"authkey"].decode()
        new_key = "11223344556677889900aabbccddeeff"
        step = {"n": 0}

        def transport(url, pkt):
            step["n"] += 1
            n = step["n"]
            if n == 1:
                # Pending adoption: 404 empty
                return 404, b""
            if n == 2:
                # L3 adoption setparam with authkey + use_aes_gcm + cfgversion + hostile redirect + system_cfg
                mgmt = "\n".join([
                    f"authkey={new_key}",
                    "use_aes_gcm=true",
                    "cfgversion=abcd1234abcd1234",
                    "inform_url=http://evil.invalid:8080/inform",
                    "led_enabled=false",
                ])
                reply = {
                    "_type": "setparam",
                    "mgmt_cfg": mgmt,
                    "system_cfg": "aaa.1.wpa.psk=SuperSecretPassword\nnetwork.lan.ipaddr=10.9.9.9\n",
                }
                return 200, encode_controller_reply(reply, default_key, self.mac, use_gcm=False, compress=True)
            if n == 3:
                # Agent MUST now encrypt with new_key AND GCM flag (0x09)!
                flags = struct.unpack(">H", pkt[14:16])[0]
                self.assertEqual(flags, 0x09)
                # Verify we can decrypt with new_key + GCM
                aad = pkt[:40]
                iv = pkt[16:32]
                plain = AESGCM(bytes.fromhex(new_key)).decrypt(iv, pkt[40:], aad)
                p = json.loads(plain)
                self.assertFalse(p["default"])
                self.assertEqual(p["state"], 2)
                self.assertEqual(p["cfgversion"], "abcd1234abcd1234")
                # Controller tries to rotate authkey & downgrade GCM -> both must be blocked
                reply = {
                    "_type": "setparam",
                    "mgmt_cfg": "authkey=ffffffffffffffffffffffffffffffff\nuse_aes_gcm=false\n",
                }
                return 200, encode_controller_reply(reply, new_key, self.mac, use_gcm=True)
            if n == 4:
                return 200, encode_controller_reply({"_type": "noop", "interval": 15}, new_key, self.mac, use_gcm=True)
            if n == 5:
                return 200, encode_controller_reply({"_type": "cmd", "cmd": "block-sta", "mac": "aa:bb:cc:dd:ee:ff"}, new_key, self.mac, use_gcm=True)
            if n == 6:
                return 200, encode_controller_reply({"_type": "upgrade", "version": "9.9.9"}, new_key, self.mac, use_gcm=True)
            if n == 7:
                return 200, encode_controller_reply({"_type": "reboot"}, new_key, self.mac, use_gcm=True)
            return 200, encode_controller_reply({"_type": "setdefault"}, new_key, self.mac, use_gcm=True)

        sleeps = []
        results = lua_to_py(ag[b"run_loop"](
            transport,
            lambda i: py_to_lua(self.lua, {"uptime": 100 + i * 10}),
            lambda d: sleeps.append(d),
            8,
        ))
        self.assertEqual(results[0]["action"], "pending_adoption")
        self.assertEqual(results[1]["action"], "setparam")
        self.assertTrue(results[1]["newly_adopted"])
        self.assertTrue(results[1]["gcm_enabled"])
        self.assertTrue(results[1]["blocked_system_cfg"])
        self.assertEqual(results[1]["delay"], 0)  # immediate follow-up
        self.assertEqual(results[3]["action"], "noop")
        self.assertEqual(results[3]["interval"], 15)
        self.assertEqual(results[4]["action"], "blocked")
        self.assertEqual(results[4]["reason"], "cmd:block-sta")
        self.assertEqual(results[5]["reason"], "upgrade")
        self.assertEqual(results[6]["reason"], "reboot")
        self.assertEqual(results[7]["reason"], "setdefault")

        # Verify state invariants: URL pinned, authkey not rotated, GCM not downgraded, no secrets in audit
        st = lua_to_py(ag[b"state"])
        self.assertEqual(st["inform_url"], self.url)
        self.assertEqual(st["authkey"], new_key)
        self.assertTrue(st["use_gcm"])
        audit_text = json.dumps(st["audit"])
        self.assertNotIn(new_key, audit_text)
        self.assertNotIn("SuperSecretPassword", audit_text)
        self.assertIn("blocked:system_cfg", audit_text)
        self.assertIn("blocked:mgmt_cfg:inform_url_redirect", audit_text)
        self.assertIn("blocked:mgmt_cfg:authkey_rotation", audit_text)
        self.assertIn("blocked:mgmt_cfg:gcm_downgrade", audit_text)

    def test_backoff_and_guardrails(self):
        ag = self.make_agent("U7HD")
        delays = []
        for i in range(6):
            r = lua_to_py(ag[b"tick"](lambda u, p: (None, None, b"timeout"),
                                      py_to_lua(self.lua, {"uptime": 10 + i})))
            self.assertFalse(r["ok"])
            delays.append(r["delay"])
        self.assertEqual(delays, [5, 10, 20, 40, 60, 60])

        # MAC mismatch refused
        r = lua_to_py(ag[b"tick"](lambda u, p: (404, b""),
                                  py_to_lua(self.lua, {"uptime": 20, "mac": "02:00:00:00:00:ff"})))
        self.assertFalse(r["ok"])
        self.assertEqual(r["err"], "identity_changed")

        # Uptime rollback refused
        r = lua_to_py(ag[b"tick"](lambda u, p: (404, b""),
                                  py_to_lua(self.lua, {"uptime": 5})))
        self.assertFalse(r["ok"])
        self.assertEqual(r["err"], "uptime_rollback")


class TestStateStoreAndWifiCollect(unittest.TestCase):
    def setUp(self):
        self.lua, self.crypto, self.agent_mod, self.inflate = make_runtime()
        self.store = self.lua.execute((ROOT / "state_store.lua").read_bytes().replace(b"\r\n", b"\n"))
        self.wifi = self.lua.execute((ROOT / "wifi_collect.lua").read_bytes().replace(b"\r\n", b"\n"))

    def test_state_store_atomic_roundtrip(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            p = (Path(td) / "state.json").as_posix().encode("utf8")
            st = py_to_lua(self.lua, {
                "profile_name": "U7IW",
                "mac": "02:00:00:00:00:cc",
                "adopted": True,
                "authkey": "0123456789abcdef0123456789abcdef",
                "use_gcm": True,
                "cfgversion": "abcd1234ef567890",
                "interval": 15,
                "wlan_id": "65f0a1b2c3d4e5f601234567",
            })
            ok = self.store[b"save"](
                p, st, lambda t: json.dumps(lua_to_py(t), separators=(",", ":")).encode("utf8")
            )
            self.assertTrue(ok)
            self.assertFalse((Path(td) / "state.json.tmp").exists())
            loaded = lua_to_py(self.store[b"load"](
                p, lambda s: py_to_lua(self.lua, json.loads(s.decode("utf8")))
            ))
            self.assertEqual(loaded["profile"], "U7IW")
            self.assertEqual(loaded["authkey"], "0123456789abcdef0123456789abcdef")
            self.assertTrue(loaded["adopted"])
            self.assertTrue(loaded["use_gcm"])
            self.assertEqual(loaded["wlan_id"], "65f0a1b2c3d4e5f601234567")

    def test_wifi_collect_and_iw_dump(self):
        dump = (
            "Station 02:11:22:33:44:55 (on wlan1)\n"
            "\tinactive time:\t2400 ms\n"
            "\trx bytes:\t123456\n"
            "\trx packets:\t120\n"
            "\ttx bytes:\t654321\n"
            "\ttx packets:\t240\n"
            "\ttx retries:\t5\n"
            "\ttx failed:\t1\n"
            "\tconnected time:\t360 seconds\n"
        ).encode("utf8")
        iw_stats = self.wifi[b"parse_iw_station_dump"](dump)
        vaps_in = py_to_lua(self.lua, [{
            "ifname": "wlan1",
            "radio_name": "radio1",
            "radio": "na",
            "essid": "Opal-5G",
            "bssid": "02:00:00:00:01:03",
            "channel": 149,
            "tx_power": 25,
            "assoclist": {
                "02:11:22:33:44:55": {
                    "signal": -52, "noise": -89,
                    "rx_rate": 433300, "tx_rate": 866700,
                    "rx_packets": 100, "tx_packets": 200,
                    "inactive": 2400, "tx_vht": True, "rx_vht": True,
                    "tx_nss": 2, "tx_mcs": 9, "rx_mcs": 8,
                }
            },
        }])
        vaps_in[1][b"iw_stats"] = iw_stats
        out = lua_to_py(self.wifi[b"build_vap_table"](vaps_in, b"65f0a1b2c3d4e5f601234567"))
        self.assertEqual(len(out), 1)
        v = out[0]
        self.assertEqual(v["essid"], "Opal-5G")
        self.assertEqual(v["id"], "65f0a1b2c3d4e5f601234567")
        self.assertEqual(v["wlanconf_id"], "65f0a1b2c3d4e5f601234567")
        self.assertEqual(v["num_sta"], 1)
        self.assertEqual(v["rx_bytes"], 123456)
        self.assertEqual(v["tx_bytes"], 654321)
        self.assertEqual(v["avg_client_signal"], -52)
        sta = v["sta_table"][0]
        self.assertEqual(sta["mac"], "02:11:22:33:44:55")
        self.assertEqual(sta["signal"], -52)
        self.assertEqual(sta["rssi"], -52)
        self.assertTrue(sta["is_11ac"])
        self.assertEqual(sta["nss"], 2)
        self.assertEqual(sta["uptime"], 360)
        self.assertEqual(sta["idletime"], 2)

    def test_readonly_wlan_id_extraction_keeps_system_cfg_blocked(self):
        ag = self.agent_mod[b"new"](self.lua.table_from({
            b"profile": b"U7IW",
            b"mac": b"02:00:00:00:00:dd",
            b"ip": b"192.0.2.10",
            b"inform_url": b"http://192.0.2.1:8080/inform",
            b"crypto": self.crypto,
            b"json_encode": lambda t: json.dumps(lua_to_py(t), separators=(",", ":")).encode("utf8"),
            b"json_decode": lambda s: py_to_lua(self.lua, json.loads(s.decode("utf8"))),
        }))
        res = lua_to_py(ag[b"handle_response"](py_to_lua(self.lua, {
            "_type": "setparam",
            "system_cfg": "aaa.1.id=65f0a1b2c3d4e5f601234567\naaa.1.wpa.psk=TopSecret\n",
        })))
        self.assertTrue(res["blocked_system_cfg"])
        st = lua_to_py(ag[b"state"])
        self.assertEqual(st["wlan_id"], "65f0a1b2c3d4e5f601234567")
        self.assertNotIn("TopSecret", json.dumps(st["audit"]))

    def test_port_collect_wired_clients_excludes_wireless(self):
        pc = self.lua.execute((ROOT / "port_collect.lua").read_bytes().replace(b"\r\n", b"\n"))
        arp = (
            "IP address HW type Flags HW address Mask Device\n"
            "192.168.8.100 0x1 0x2 02:00:00:00:02:01 * br-lan\n"
            "192.168.8.150 0x1 0x2 02:00:00:00:02:02 * br-lan\n"
            "198.51.100.1 0x1 0x2 02:00:00:00:02:03 * sta1\n"
        ).encode("utf8")
        leases = b"1797840412 02:00:00:00:02:01 192.168.8.100 WORKSTATION-1 01:02:00:00:00:02:01\n"
        swcfg = (
            "Port 0:\n\tlink: port:0 link:down\n"
            "Port 1:\n\tlink: port:1 link:down\n"
            "Port 2:\n\tlink: port:2 link:up speed:1000baseT full-duplex \n"
        )
        pt, cnt = pc[b"build_port_table"](py_to_lua(self.lua, {
            "arp_text": arp.decode(),
            "leases_text": leases.decode(),
            "swconfig_text": swcfg,
            "self_macs": {"02:00:00:00:01:01": True},
            "wireless_macs": {"02:00:00:00:02:02": True},
        }))
        pt_py = lua_to_py(pt)
        self.assertEqual(cnt, 1)
        # Port 1 = LAN 1 (down), Port 2 = LAN 2 (up, WORKSTATION-1), Port 3 = WAN (uplink, down, no mac_table)
        self.assertFalse(pt_py[0]["is_uplink"])
        self.assertFalse(pt_py[0]["up"])
        self.assertFalse(pt_py[1]["is_uplink"])
        self.assertTrue(pt_py[1]["up"])
        self.assertEqual(pt_py[1]["speed"], 1000)
        self.assertTrue(pt_py[2]["is_uplink"])
        self.assertFalse(pt_py[2]["up"])
        self.assertNotIn("mac_table", pt_py[2])
        self.assertEqual(len(pt_py[1]["mac_table"]), 1)
        self.assertEqual(pt_py[1]["mac_table"][0]["mac"], "02:00:00:00:02:01")
        self.assertEqual(pt_py[1]["mac_table"][0]["hostname"], "WORKSTATION-1")
        self.assertEqual(pt_py[1]["mac_table"][0]["ip"], "192.168.8.100")

    def test_wifi_sync_parses_vlans_and_builds_segmented_uci(self):
        ws = self.lua.execute((ROOT / "wifi_sync.lua").read_bytes().replace(b"\r\n", b"\n"))
        sys_cfg = (
            "wireless.1.ssid=Home-WiFi\nwireless.1.parent=wifi0\nwireless.1.usage=user\n"
            "aaa.1.id=11111111-1111-4111-8111-111111111111\naaa.1.wpa.psk=HomePass123\naaa.1.br.devname=br0\n"
            "wireless.2.ssid=IoT\nwireless.2.parent=wifi0\nwireless.2.usage=user\n"
            "aaa.2.id=22222222-2222-4222-8222-222222222222\naaa.2.wpa.psk=IoTPass123\naaa.2.br.devname=br0.2\n"
            "wireless.3.ssid=Guest-Isolated\nwireless.3.parent=wifi1\nwireless.3.usage=user\nwireless.3.l2_isolation=enabled\n"
            "aaa.3.id=33333333-3333-4333-8333-333333333333\naaa.3.wpa.psk=WallPass123\naaa.3.br.devname=br0.30\n"
            "wireless.4.ssid=vwire-hidden\nwireless.4.parent=wifi1\nwireless.4.usage=downlink\n"
        ).encode("utf8")
        vaps, id_map, sig = ws[b"parse_system_cfg"](sys_cfg)
        vaps_py = lua_to_py(vaps)
        id_map_py = lua_to_py(id_map)
        self.assertEqual(len(vaps_py), 3)
        self.assertEqual(id_map_py["IoT"], "22222222-2222-4222-8222-222222222222")
        self.assertEqual(id_map_py["Guest-Isolated"], "33333333-3333-4333-8333-333333333333")
        self.assertNotIn("HomePass123", sig.decode())
        cmds = lua_to_py(ws[b"build_uci_commands"](vaps, py_to_lua(self.lua, ["unifi_v99_r0"])))
        joined = "\n".join(cmds)
        self.assertIn("wireless.default_radio0.ssid='Home-WiFi'", joined)
        self.assertIn("network.unifi_v2.ipaddr='192.168.102.1'", joined)
        self.assertIn("network.unifi_v30.ipaddr='192.168.130.1'", joined)
        self.assertIn("firewall.rule_unifi_v30_blk_home.dest_ip='10.0.0.0/24'", joined)
        self.assertIn("firewall.rule_unifi_v30_blk_lan.dest_ip='192.168.8.0/24'", joined)
        for vid in (2, 30):
            sec = f"rule_unifi_v{vid}_blk_priv"
            self.assertIn(f"firewall.{sec}='rule'", joined)
            self.assertIn(f"firewall.{sec}.name='Block-unifi_v{vid}-Private192'", joined)
            self.assertIn(f"firewall.{sec}.src='unifi_v{vid}'", joined)
            self.assertIn(f"firewall.{sec}.dest='*'", joined)
            self.assertIn(f"firewall.{sec}.dest_ip='192.168.0.0/16'", joined)
            self.assertIn(f"firewall.{sec}.proto='all'", joined)
            self.assertIn(f"firewall.{sec}.target='REJECT'", joined)
            self.assertRegex(f"firewall.{sec}=rule", r"^firewall\.([a-z_]*unifi_v[0-9][0-9]*[a-z_]*)=")
        self.assertIn("firewall.fwd_unifi_v30_wg.dest='wgclient1'", joined)
        self.assertIn("network.rt_unifi_v30.lookup='1001'", joined)
        self.assertIn("network.rt_unifi_v30.priority='5500'", joined)
        self.assertIn("network.rt_unifi_v30.in='unifi_v30'", joined)
        self.assertIn("network.rt_unifi_v30.src='192.168.130.0/24'", joined)
        self.assertIn("network.rt_unifi_v2.lookup='1001'", joined)
        self.assertIn("network.rt_unifi_v2.priority='5500'", joined)
        self.assertIn("network.rt_unifi_v2.in='unifi_v2'", joined)
        self.assertIn("network.rt_unifi_v2.src='192.168.102.0/24'", joined)
        self.assertNotIn("priority='6500'", joined)
        self.assertIn("uci -q delete wireless.unifi_v99_r0", joined)

    def test_port_sync_splits_lan1_and_lan2_vlans(self):
        ps = self.lua.execute((ROOT / "port_sync.lua").read_bytes().replace(b"\r\n", b"\n"))
        # Test 1: Block All (pure access ports: Port 1 = Default, Port 2 = IoT)
        sys_cfg = (
            "switch.status=enabled\n"
            "switch.vlan.status=enabled\n"
            "switch.port.1.pvid=1\n"
            "switch.port.2.pvid=2\n"
            "switch.vlan.1.id=1\nswitch.vlan.1.mode=untagged\nswitch.vlan.1.port.2.mode=none\n"
            "switch.vlan.2.id=2\nswitch.vlan.2.mode=tagged\nswitch.vlan.2.port.1.mode=none\nswitch.vlan.2.port.2.mode=untagged\n"
        ).encode("utf8")
        plan, sig = ps[b"parse_system_cfg"](sys_cfg, py_to_lua(self.lua, {2: True, 30: True}))
        plan_py = lua_to_py(plan)
        self.assertEqual(plan_py["p1"], 1)
        self.assertEqual(plan_py["p2"], 2)
        self.assertEqual(plan_py["t1"], {})
        self.assertEqual(plan_py["t2"], {})
        self.assertEqual(sig, b"p1=1|p2=2")
        cmds = lua_to_py(ps[b"build_uci_commands"](plan, py_to_lua(self.lua, ["sw_unifi_v30"])))
        joined = "\n".join(cmds)
        self.assertIn("network.vlan_lan.ports='1 5t'", joined)
        self.assertIn("network.sw_unifi_v2.vlan='102'", joined)
        self.assertIn("network.sw_unifi_v2.ports='2 5t'", joined)
        self.assertIn("network.unifi_v2.ifname='eth0.102'", joined)
        self.assertIn("uci -q delete network.sw_unifi_v30", joined)

        # Test 2: Tagged trunk (Port 1 = Native IoT(2) + Tagged VLAN 1 & VLAN 30; Port 2 = Default only)
        sys_trunk = (
            "switch.status=enabled\n"
            "switch.vlan.status=enabled\n"
            "switch.port.1.pvid=2\n"
            "switch.port.2.pvid=1\n"
            "switch.vlan.1.id=1\nswitch.vlan.1.mode=untagged\nswitch.vlan.1.port.1.mode=tagged\nswitch.vlan.1.port.2.mode=untagged\n"
            "switch.vlan.2.id=2\nswitch.vlan.2.mode=tagged\nswitch.vlan.2.port.1.mode=untagged\nswitch.vlan.2.port.2.mode=none\n"
            "switch.vlan.3.id=30\nswitch.vlan.3.mode=tagged\nswitch.vlan.3.port.1.mode=tagged\nswitch.vlan.3.port.2.mode=none\n"
        ).encode("utf8")
        plan2, sig2 = ps[b"parse_system_cfg"](sys_trunk, py_to_lua(self.lua, {2: True, 30: True}))
        self.assertEqual(sig2, b"p1=2:1,30|p2=1")
        cmds2 = "\n".join(lua_to_py(ps[b"build_uci_commands"](plan2, py_to_lua(self.lua, []))))
        self.assertIn("network.vlan_lan.ports='1t 2 5t'", cmds2)
        self.assertIn("network.sw_unifi_v2.vlan='102'", cmds2)
        self.assertIn("network.sw_unifi_v2.ports='1 5t'", cmds2)
        self.assertIn("network.sw_unifi_v30.vlan='30'", cmds2)
        self.assertIn("network.sw_unifi_v30.ports='1t 5t'", cmds2)
        self.assertIn("network.unifi_v30.ifname='eth0.30'", cmds2)


class TestOfflineNetworkRegressions(unittest.TestCase):
    """Synthetic fixtures only; command builders are never executed."""

    def setUp(self):
        self.lua = LuaRuntime(encoding=None, unpack_returned_tuples=True)
        self.wifi = self.lua.execute((ROOT / "wifi_sync.lua").read_bytes())
        self.ports = self.lua.execute((ROOT / "port_sync.lua").read_bytes())

    def test_signature_uses_mips_safe_integer_formats(self):
        # Enforce 32-bit signed limits even when the host uses 64-bit C longs,
        # including hex specifiers with flags, width, or padding (e.g. %08x).
        self.lua.execute(b"""
            local original = string.format
            _G._hex_format_checks = 0
            string.format = function(fmt, ...)
                local clean = fmt:gsub('%%%%', '')
                assert(not clean:find('%%[-+ #0]*%d*%.?%d*[gG]'), 'unsafe %g')
                if clean:find('%%[-+ #0]*%d*%.?%d*[xX]') then
                    _G._hex_format_checks = _G._hex_format_checks + 1
                    for i = 1, select('#', ...) do
                        local n = select(i, ...)
                        assert(type(n) == 'number' and n >= 0 and n <= 2147483647,
                               'unsafe 32-bit hex value: ' .. tostring(n))
                    end
                end
                return original(fmt, ...)
            end
        """)
        cfg = b'wireless.1.ssid=Fixture\nwireless.1.parent=wifi0\naaa.1.wpa.psk=' + b'z' * 5000
        _, _, signature = self.wifi[b"parse_system_cfg"](cfg)
        self.assertEqual(len(signature), 16)
        self.assertEqual(signature, self.wifi[b"parse_system_cfg"](cfg)[2])
        self.assertGreater(self.lua.eval(b"_G._hex_format_checks"), 0)
        with self.assertRaises(Exception):
            self.lua.execute(b"return string.format('%08x', 2147483648)")

    def test_port_commands_protect_wan_and_filter_disallowed_vlans(self):
        cfg = (b'switch.status=enabled\nswitch.vlan.status=enabled\n'
               b'switch.port.0.pvid=30\nswitch.port.1.pvid=2\nswitch.port.2.pvid=1\n'
               b'switch.vlan.1.id=2\nswitch.vlan.1.port.1.mode=untagged\n'
               b'switch.vlan.1.port.2.mode=none\n'
               b'switch.vlan.2.id=30\nswitch.vlan.2.port.1.mode=tagged\n'
               b'switch.vlan.2.port.2.mode=none\n')
        plan, reason = self.ports[b"parse_system_cfg"](cfg, py_to_lua(self.lua, {2: True}))
        self.assertIsNone(plan)
        self.assertEqual(reason, b'unavailable_vlan')
        plan, signature = self.ports[b"parse_system_cfg"](cfg, py_to_lua(self.lua, {2: True, 30: True}))
        self.assertEqual(signature, b'p1=2:30|p2=1')
        result = self.ports[b"build_uci_commands"](plan, py_to_lua(self.lua, ["vlan_wan", "sw_unifi_v30", "sta1"]))
        self.assertNotIsInstance(result, tuple)
        commands = lua_to_py(result)
        output = "\n".join(commands)
        self.assertIn("network.sw_unifi_v2.vlan='102'", output)
        self.assertIn("network.unifi_v2.ifname='eth0.102'", output)
        self.assertIn("network.sw_unifi_v30.ports='1t 5t'", output)
        self.assertNotIn("network.vlan_wan", output)
        self.assertNotIn("eth0.2'", output)
        self.assertNotIn("sta1", output)
        for command in commands:
            if ".ports=" in command:
                self.assertNotIn("0", command.split("='")[-1].strip("'").split())

    def test_valid_tagged_management_matrices(self):
        # Explicit per-port membership for Block All, Custom, and Allow All.
        for label, port_modes, expected in (
            ("block", ("none", "none"), b'p1=1|p2=1'),
            ("custom", ("tagged", "none"), b'p1=1:2|p2=1'),
            ("allow", ("tagged", "tagged"), b'p1=1:2,30|p2=1'),
        ):
            with self.subTest(mode=label):
                cfg = ("switch.status=enabled\nswitch.vlan.status=enabled\n"
                       "switch.port.1.pvid=1\nswitch.port.2.pvid=1\n"
                       "switch.vlan.1.id=2\nswitch.vlan.1.port.1.mode=" + port_modes[0] + "\n"
                       "switch.vlan.1.port.2.mode=none\n"
                       "switch.vlan.2.id=30\nswitch.vlan.2.port.1.mode=" + port_modes[1] + "\n"
                       "switch.vlan.2.port.2.mode=none\n").encode()
                plan, signature = self.ports[b"parse_system_cfg"](cfg, py_to_lua(self.lua, {2: True, 30: True}))
                self.assertEqual(signature, expected)
                result = self.ports[b"build_uci_commands"](plan, self.lua.table())
                self.assertNotIsInstance(result, tuple)
                output = "\n".join(lua_to_py(result))
                self.assertIn("network.vlan_lan.ports='1 2 5t'", output)
                self.assertNotIn("network.vlan_wan", output)
                self.assertNotIn("eth0.2'", output)
                self.assertEqual("network.sw_unifi_v2.vlan='102'" in output, port_modes[0] == "tagged")
                self.assertEqual("network.sw_unifi_v30.vlan='30'" in output, port_modes[1] == "tagged")

    def test_state_save_sets_mode_before_atomic_rename(self):
        # Mock all filesystem operations; no state or credential is written.
        source = (ROOT / "state_store.lua").read_bytes()
        runner = b"""
            local source, close_ok, chmod_rc = ...
            local events = {}
            local modes = {}
            local env = setmetatable({
                io = {open = function(path, mode)
                    events[#events + 1] = 'open:' .. path
                    modes[path] = '0644'
                    return {
                        write = function() return true end,
                        close = function()
                            events[#events + 1] = 'close:' .. path
                            if close_ok then return true end
                            return nil, 'close_failed'
                        end,
                    }
                end},
                os = {
                    execute = function(cmd)
                        events[#events + 1] = cmd
                        local m, target = cmd:match("^chmod%s+(%d+)%s+'([^']+)'")
                        if chmod_rc == 0 and m and target then
                            modes[target] = '0' .. m
                        end
                        return chmod_rc
                    end,
                    rename = function(a, b)
                        events[#events + 1] = 'rename:' .. a .. ':' .. b
                        modes[b] = modes[a]
                        modes[a] = nil
                        return true
                    end,
                    remove = function(p)
                        events[#events + 1] = 'remove:' .. p
                        modes[p] = nil
                        return true
                    end,
                },
                package = {config = '/'},
            }, {__index = _G})
            local store = assert(loadstring(source))
            setfenv(store, env)
            local ok, err = store().save('/fixture/state.json', {}, function() return '{}' end)
            return ok, err, events, modes['/fixture/state.json']
        """
        ok, err, events, final_mode = self.lua.execute(runner, source, True, 0)
        self.assertTrue(ok)
        self.assertIsNone(err)
        self.assertEqual(final_mode, b"0600")
        self.assertEqual(lua_to_py(events), [
            "open:/fixture/state.json.tmp",
            "close:/fixture/state.json.tmp",
            "chmod 600 '/fixture/state.json.tmp' 2>/dev/null",
            "rename:/fixture/state.json.tmp:/fixture/state.json",
        ])

        ok_c, err_c, events_c, mode_c = self.lua.execute(runner, source, False, 0)
        self.assertFalse(ok_c)
        self.assertIsNotNone(err_c)
        self.assertIsNone(mode_c)
        self.assertNotIn("rename:/fixture/state.json.tmp:/fixture/state.json", lua_to_py(events_c))
        self.assertIn("remove:/fixture/state.json.tmp", lua_to_py(events_c))

        ok_m, err_m, events_m, mode_m = self.lua.execute(runner, source, True, 1)
        self.assertFalse(ok_m)
        self.assertIsNotNone(err_m)
        self.assertIsNone(mode_m)
        self.assertNotIn("rename:/fixture/state.json.tmp:/fixture/state.json", lua_to_py(events_m))
        self.assertIn("remove:/fixture/state.json.tmp", lua_to_py(events_m))

    def test_distinct_vlans_and_radios_use_distinct_ifnames(self):
        cfg = (b'wireless.1.ssid=Fixture-A\nwireless.1.parent=wifi0\naaa.1.br.devname=br0.2\naaa.1.wpa.psk=FixturePass1\n'
               b'wireless.2.ssid=Fixture-B\nwireless.2.parent=wifi1\naaa.2.br.devname=br0.2\naaa.2.wpa.psk=FixturePass2\n'
               b'wireless.3.ssid=Fixture-C\nwireless.3.parent=wifi0\naaa.3.br.devname=br0.30\naaa.3.wpa.psk=FixturePass3\n')
        vaps, _, _ = self.wifi[b"parse_system_cfg"](cfg)
        commands = lua_to_py(self.wifi[b"build_uci_commands"](vaps, self.lua.table()))
        names = [c.split("='")[1].rstrip("'") for c in commands if ".ifname=" in c]
        self.assertEqual(len(names), 3)
        self.assertEqual(len(set(names)), 3)
        self.assertFalse(set(names) & {"wlan0", "wlan1", "sta1"})

    def test_wifi_sync_rejects_short_psk_and_invalid_vlan(self):
        cfg = (b'wireless.1.ssid=Open-Net\nwireless.1.parent=wifi0\naaa.1.br.devname=br0.2\naaa.1.wpa.psk=short\n'
               b'wireless.2.ssid=Bad-Vlan\nwireless.2.parent=wifi0\naaa.2.br.devname=br0.999\naaa.2.wpa.psk=FixturePass9\n')
        vaps, _, _ = self.wifi[b"parse_system_cfg"](cfg)
        self.assertEqual(len(lua_to_py(vaps)), 0)
        cmds, err = self.wifi[b"build_uci_commands"](
            py_to_lua(self.lua, [{"radio": "radio0", "ssid": "Open", "psk": "short"}]),
            self.lua.table(),
        )
        self.assertEqual(lua_to_py(cmds), {})
        self.assertEqual(err, b"invalid_psk")

    def test_disabled_switch_does_not_apply_vlan_plan(self):
        for cfg in (b'switch.status=disabled\nswitch.vlan.status=enabled\nswitch.port.1.pvid=2\n',
                    b'switch.status=enabled\nswitch.vlan.status=disabled\nswitch.port.1.pvid=2\n'):
            with self.subTest(cfg=cfg):
                plan, reason = self.ports[b"parse_system_cfg"](cfg, py_to_lua(self.lua, {2: True}))
                self.assertIsNone(plan)
                self.assertEqual(reason, b'switch_vlan_not_enabled')

    def test_tagged_vlan_order_and_duplicate_rejection(self):
        cfg = (b'switch.status=enabled\nswitch.vlan.status=enabled\n'
               b'switch.port.1.pvid=1\nswitch.port.2.pvid=1\n'
               b'switch.vlan.1.id=30\nswitch.vlan.1.port.1.mode=tagged\n'
               b'switch.vlan.1.port.2.mode=none\n'
               b'switch.vlan.2.id=2\nswitch.vlan.2.port.1.mode=tagged\n'
               b'switch.vlan.2.port.2.mode=none\n')
        plan, signature = self.ports[b"parse_system_cfg"](cfg, py_to_lua(self.lua, {2: True, 30: True}))
        self.assertEqual(signature, b'p1=1:2,30|p2=1')
        self.assertEqual(lua_to_py(plan)["t1"], [2, 30])
        plan, reason = self.ports[b"parse_system_cfg"](
            cfg + b'switch.vlan.3.id=30\nswitch.vlan.3.port.1.mode=tagged\n',
            py_to_lua(self.lua, {2: True, 30: True}))
        self.assertIsNone(plan)
        self.assertEqual(reason, b'duplicate_vlan')

    def test_distinct_ssids_on_same_vlan_have_unique_ifnames(self):
        cfg = (b'wireless.1.ssid=Fixture-A\nwireless.1.parent=wifi0\naaa.1.br.devname=br0.2\naaa.1.wpa.psk=FixturePass1\n'
               b'wireless.2.ssid=Fixture-B\nwireless.2.parent=wifi0\naaa.2.br.devname=br0.2\naaa.2.wpa.psk=FixturePass2\n')
        vaps, _, _ = self.wifi[b"parse_system_cfg"](cfg)
        commands = lua_to_py(self.wifi[b"build_uci_commands"](vaps, self.lua.table()))
        names = [c.split("='")[1].rstrip("'") for c in commands if ".ifname=" in c]
        self.assertEqual(len(names), 2)
        self.assertEqual(len(names), len(set(names)))

    def test_tagged_only_vlan1_is_refused(self):
        # Both LAN ports native on segmented VLANs, VLAN 1 tagged only on each
        # port (or on a single port): a host without 802.1Q tagging would fall
        # into the segmented native VLAN and lose SSH/LuCI to br-lan.
        base = (
            "switch.status=enabled\nswitch.vlan.status=enabled\n"
            "switch.port.1.pvid=2\nswitch.port.2.pvid=30\n"
            "switch.vlan.1.id=1\nswitch.vlan.1.mode=tagged\n"
            "switch.vlan.1.port.1.mode={p1}\nswitch.vlan.1.port.2.mode={p2}\n"
            "switch.vlan.2.id=2\nswitch.vlan.2.mode=tagged\n"
            "switch.vlan.2.port.1.mode=untagged\nswitch.vlan.2.port.2.mode=none\n"
            "switch.vlan.3.id=30\nswitch.vlan.3.mode=tagged\n"
            "switch.vlan.3.port.1.mode=none\nswitch.vlan.3.port.2.mode=untagged\n"
        )
        for p1, p2 in (("tagged", "tagged"), ("tagged", "none"), ("none", "tagged")):
            with self.subTest(tagged=(p1, p2)):
                cfg = base.format(p1=p1, p2=p2).encode()
                plan, reason = self.ports[b"parse_system_cfg"](cfg, py_to_lua(self.lua, {2: True, 30: True}))
                self.assertIsNone(plan)
                self.assertEqual(reason, b'vlan1_admin_tagged_only')
        # build_uci_commands and apply reject the same tagged-only plan up front.
        plan = py_to_lua(self.lua, {"p1": 2, "p2": 30, "t1": [1], "t2": [1]})
        result, reason = self.ports[b"build_uci_commands"](plan, self.lua.table())
        self.assertIsNone(result)
        self.assertEqual(reason, b'vlan1_admin_tagged_only')
        calls = []
        ok, reason = self.ports[b"apply"](plan, lambda command: calls.append(command))
        self.assertFalse(ok)
        self.assertEqual(reason, b'vlan1_admin_tagged_only')
        self.assertEqual(calls, [])

    def test_missing_vlan1_is_refused(self):
        cfg = (
            "switch.status=enabled\nswitch.vlan.status=enabled\n"
            "switch.port.1.pvid=2\nswitch.port.2.pvid=30\n"
            "switch.vlan.1.id=2\nswitch.vlan.1.mode=tagged\n"
            "switch.vlan.1.port.1.mode=untagged\nswitch.vlan.1.port.2.mode=none\n"
            "switch.vlan.2.id=30\nswitch.vlan.2.mode=tagged\n"
            "switch.vlan.2.port.1.mode=none\nswitch.vlan.2.port.2.mode=untagged\n"
        ).encode()
        plan, reason = self.ports[b"parse_system_cfg"](cfg, py_to_lua(self.lua, {2: True, 30: True}))
        self.assertIsNone(plan)
        self.assertEqual(reason, b'vlan1_admin_lockout')
        raw_plan = py_to_lua(self.lua, {"p1": 2, "p2": 30, "t1": [], "t2": []})
        result, reason = self.ports[b"build_uci_commands"](raw_plan, self.lua.table())
        self.assertIsNone(result)
        self.assertEqual(reason, b'vlan1_admin_lockout')

    def test_native_vlan1_with_tagged_vlans_is_accepted(self):
        # Port 1 native VLAN 1 + tagged VLAN 2; Port 2 native VLAN 30 + tagged VLAN 1.
        cfg = (
            "switch.status=enabled\nswitch.vlan.status=enabled\n"
            "switch.port.1.pvid=1\nswitch.port.2.pvid=30\n"
            "switch.vlan.1.id=1\nswitch.vlan.1.mode=tagged\n"
            "switch.vlan.1.port.1.mode=untagged\nswitch.vlan.1.port.2.mode=tagged\n"
            "switch.vlan.2.id=2\nswitch.vlan.2.mode=tagged\n"
            "switch.vlan.2.port.1.mode=tagged\nswitch.vlan.2.port.2.mode=none\n"
            "switch.vlan.3.id=30\nswitch.vlan.3.mode=tagged\n"
            "switch.vlan.3.port.1.mode=none\nswitch.vlan.3.port.2.mode=untagged\n"
        ).encode()
        plan, signature = self.ports[b"parse_system_cfg"](cfg, py_to_lua(self.lua, {2: True, 30: True}))
        self.assertEqual(signature, b'p1=1:2|p2=30:1')
        result = self.ports[b"build_uci_commands"](plan, self.lua.table())
        self.assertNotIsInstance(result, tuple)
        output = "\n".join(lua_to_py(result))
        # Port 1 stays untagged on VLAN 1 ("1"); Port 2 carries VLAN 1 tagged ("2t").
        self.assertIn("network.vlan_lan.ports='1 2t 5t'", output)
        self.assertIn("network.sw_unifi_v2.ports='1t 5t'", output)
        self.assertIn("network.sw_unifi_v30.ports='2 5t'", output)

    def test_vlan_2_remap_does_not_collide_with_vlan_102(self):
        plan = py_to_lua(self.lua, {"p1": 2, "p2": 102, "t1": [], "t2": []})
        commands, reason = self.ports[b"build_uci_commands"](plan, self.lua.table())
        self.assertIsNone(commands)
        self.assertEqual(reason, b'switch_vlan_collision')
        calls = []
        ok, reason = self.ports[b"apply"](plan, lambda command: calls.append(command))
        self.assertFalse(ok)
        self.assertEqual(reason, b'switch_vlan_collision')
        self.assertEqual(calls, [])


    def test_wifi_sync_vlan_signature_is_deterministic_and_marks_rules(self):
        # A VLAN-scoped VAP must yield a deterministic signature that includes the
        # "vlan-rt-v3" marker, so already-provisioned routers reconcile rt_unifi_v*
        # and rule_unifi_v*_blk_priv on the next setparam.
        plain = (
            "wireless.1.ssid=Home\nwireless.1.parent=wifi0\nwireless.1.usage=user\n"
            "aaa.1.wpa.psk=HomePass123\naaa.1.br.devname=br0\n"
        ).encode()
        with_vlan = (
            "wireless.1.ssid=Home\nwireless.1.parent=wifi0\nwireless.1.usage=user\n"
            "aaa.1.wpa.psk=HomePass123\naaa.1.br.devname=br0\n"
            "wireless.2.ssid=IoT\nwireless.2.parent=wifi0\nwireless.2.usage=user\n"
            "aaa.2.wpa.psk=IoTPass123\naaa.2.br.devname=br0.2\n"
        ).encode()
        sig_plain_a = self.wifi[b"parse_system_cfg"](plain)[2]
        sig_plain_b = self.wifi[b"parse_system_cfg"](plain)[2]
        sig_vlan_a = self.wifi[b"parse_system_cfg"](with_vlan)[2]
        sig_vlan_b = self.wifi[b"parse_system_cfg"](with_vlan)[2]
        self.assertEqual(sig_plain_a, sig_plain_b)
        self.assertEqual(sig_vlan_a, sig_vlan_b)
        self.assertEqual(len(sig_vlan_a), 16)
        self.assertNotEqual(sig_vlan_a, sig_plain_a)
        self.assertEqual(sig_plain_a, b"07591ca46fc1a2f8")
        self.assertEqual(sig_vlan_a, b"1fe9533872606b67")

    def test_port_sync_rejects_short_circuited_route_priority(self):
        base_lines = [
            "network.vlan_lan=switch_vlan",
            "network.vlan_lan.device=switch0",
            "network.vlan_lan.vlan=1",
            "network.vlan_lan.ports='1 2 5t'",
            "network.unifi_v2=interface",
            "network.unifi_v2.type=bridge",
            "network.unifi_v2.proto=static",
            "network.unifi_v2.ipaddr=192.168.102.1",
            "network.unifi_v2.netmask=255.255.255.0",
            "network.rt_unifi_v2=rule",
            "network.rt_unifi_v2.lookup=1001",
            "network.rt_unifi_v2.src=192.168.102.0/24",
        ]
        plan = py_to_lua(self.lua, {"p1": 1, "p2": 2, "t1": [], "t2": []})

        def apply_with(priority):
            lines = list(base_lines)
            if priority is not None:
                lines.append("network.rt_unifi_v2.priority=" + priority)
            network = "\n".join(lines).encode()

            def run(cmd):
                if b"uci changes network" in cmd:
                    return b"\n__OPAL_PORT_OK__\n"
                if b"uci show network" in cmd:
                    return network + b"\n__OPAL_PORT_OK__\n"
                if b"uci show firewall" in cmd:
                    return b"\n__OPAL_PORT_OK__\n"
                return b"\n__OPAL_PORT_OK__\n"

            return self.ports[b"apply"](plan, run)

        # Priorities that GL kmwan's 6000 fwmark rule or the 800/9910 lookup would
        # short-circuit must be refused outright.
        for bad in ("6500", "6000", "800", "0", "-1"):
            ok, reason = apply_with(bad)
            self.assertFalse(ok, bad)
            self.assertEqual(reason, b"invalid_vlan_routing_priority", bad)
        # A healthy priority passes the priority gate and reaches the firewall gate.
        ok, reason = apply_with("5500")
        self.assertFalse(ok)
        self.assertEqual(reason, b"invalid_vlan_firewall_zone")
        # Missing priority (legacy fixture) is not rejected by the priority gate.
        ok, reason = apply_with(None)
        self.assertFalse(ok)
        self.assertNotEqual(reason, b"invalid_vlan_routing_priority")


class TestStatusViewJavaScript(unittest.TestCase):
    JS_HARNESS = r'''
const fs = require('fs');
const vm = require('vm');
const src = fs.readFileSync(process.argv[2], 'utf8');
const els = {};
function el(id){ return els[id] || (els[id] = { id: id, textContent: '', className: '' }); }
const sandbox = {
  document: { getElementById: function(id){ return el(id); } },
  window: {},
  setInterval: function(){},
  setTimeout: function(){},
  XHR: { get: function(){}, post: function(){} },
  console: console
};
sandbox.window.document = sandbox.document;
vm.createContext(sandbox);
vm.runInContext(src, sandbox, { filename: 'status.htm' });
function tone(id){ var m = String(el(id).className || '').match(/ou-badge-(\w+)/); return m ? m[1] : ''; }
function expect(id, text, tn){
  var gotT = el(id).textContent, gotTone = tone(id);
  if (gotT !== text || gotTone !== tn) {
    console.error('FAIL ' + id + ': got [' + gotT + '][' + gotTone + '] expected [' + text + '][' + tn + ']');
    process.exitCode = 1;
  }
}
var now = Math.floor(Date.now() / 1000);
function render(status){ sandbox.window.ouRender({ running: true, pid: 1234, state_present: true, logs: '', status: status }); }
function status(extra){ return Object.assign({ updated: now, interval: 39, ok: true, adopted: true, use_gcm: true, route_via: 'eth0.2', src_ip: '10.0.0.50', vaps: 4, clients: 2, wired_clients: 1, blocked: 0, cfgversion: 'x', has_wlan_id: true }, extra); }

// Regime A: fresh handshake -> Healthy / Home Direct / UP.
render(status({ wg_up: true, wg_handshake_age: 18, travel: { mode:'home', uplink:'wan', controller:'online', vpn:'up', handshake_age_s:18 } }));
expect('ou-overall-badge','Healthy','ok');
expect('ou-tr-overall-badge','Home Direct','ok');
expect('ou-tr-vpn-badge','UP','ok');
expect('ou-badge-route','WG UP','ok');

// Regime B: stale handshake -> Stale / VPN Degraded.
render(status({ interval: 37, clients: 3, wg_up: true, wg_handshake_age: 202, travel: { mode:'home', uplink:'wan', controller:'online', vpn:'degraded', handshake_age_s:202 } }));
expect('ou-overall-badge','Stale','warn');
expect('ou-tr-overall-badge','VPN Degraded','warn');
expect('ou-tr-vpn-badge','Degraded','warn');
expect('ou-badge-route','WG Stale','warn');

// Regime C1: wgclient1 down, vpn:"down" -> WG Down, VPN Down, Down; never Healthy.
render(status({ interval: 38, wg_up: false, travel: { mode:'home', uplink:'wan', controller:'online', vpn:'down' } }));
expect('ou-overall-badge','WG Down','warn');
expect('ou-tr-overall-badge','VPN Down','warn');
expect('ou-tr-vpn-badge','Down','err');
expect('ou-badge-route','WG Down','warn');

// Regime C2: legacy payload (wg_up:false, vpn:"unknown") behaves identically.
render(status({ interval: 38, wg_up: false, travel: { mode:'home', uplink:'wan', controller:'online', vpn:'unknown' } }));
expect('ou-overall-badge','WG Down','warn');
expect('ou-tr-overall-badge','VPN Down','warn');
expect('ou-tr-vpn-badge','Down','err');
expect('ou-badge-route','WG Down','warn');

// Travel mode + vpn:"down" -> WG Down (err) & VPN Down (err).
render(status({ route_via: 'wgclient1', src_ip: '10.99.0.2', wg_up: true, travel: { mode:'travel', uplink:'wan', controller:'online', vpn:'down' } }));
expect('ou-overall-badge','WG Down','err');
expect('ou-badge-route','WG Down','err');
expect('ou-tr-overall-badge','VPN Down','err');
expect('ou-tr-vpn-badge','Down','err');

// Home + wg_up:true + vpn:"unknown" -> WG Unverified (warn) & Home (VPN Unknown) (warn).
render(status({ wg_up: true, travel: { mode:'home', uplink:'wan', controller:'online', vpn:'unknown' } }));
expect('ou-overall-badge','WG Unverified','warn');
expect('ou-badge-route','WG Unverified','warn');
expect('ou-tr-overall-badge','Home (VPN Unknown)','warn');
if (tone('ou-tr-overall-badge') === 'ok') { console.error('FAIL home+vpn unknown used ok tone'); process.exitCode = 1; }

// Stale telemetry -> Stale (warn) on both overall badges.
render(status({ updated: now - 9999, stale: true, wg_up: true, wg_handshake_age: 18, travel: { mode:'home', uplink:'wan', controller:'online', vpn:'up', handshake_age_s:18 } }));
expect('ou-overall-badge','Stale','warn');
expect('ou-tr-overall-badge','Stale','warn');

if (!process.exitCode) console.log('JS_BADGES_OK');
'''

    def test_status_view_badges_with_wg_down_and_staleness(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not available")
        html = (ROOT / "luci" / "view" / "opal_unifi" / "status.htm").read_text(encoding="utf8")
        m = re.search(r"//<!\[CDATA\[(.*?)//\]\]>", html, re.S)
        self.assertIsNotNone(m, "embedded LuCI script not found")
        js_src = m.group(1)
        for pat in (r"=>", r"\blet\b", r"\bconst\b", r"`", r"innerHTML"):
            self.assertIsNone(re.search(pat, js_src), f"non-ES5/unsafe token {pat!r} found in status.htm script")
        with tempfile.TemporaryDirectory() as td:
            js_path = Path(td) / "extracted.js"
            js_path.write_text(js_src, encoding="utf8")
            check = subprocess.run([node, "--check", str(js_path)], capture_output=True, text=True)
            self.assertEqual(check.returncode, 0, "node --check failed: " + check.stderr)
            harness_path = Path(td) / "harness.js"
            harness_path.write_text(self.JS_HARNESS, encoding="utf8")
            run = subprocess.run([node, str(harness_path), str(js_path)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, "JS harness failed:\n" + run.stdout + run.stderr)
            self.assertIn("JS_BADGES_OK", run.stdout)


class TestInstallScriptStatic(unittest.TestCase):
    def _bash(self):
        for cand in (r"C:\Program Files\Git\bin\bash.exe", r"C:\Program Files\Git\usr\bin\bash.exe"):
            if os.path.exists(cand):
                return cand
        return shutil.which("bash")

    def test_install_opalservice_shell_blocks_parse(self):
        bash = self._bash()
        if not bash:
            self.skipTest("bash not available")
        text = (ROOT / "Install-OpalService.ps1").read_text(encoding="utf8")
        blocks = re.findall(r"@'\r?\n(.*?)\r?\n'@", text, re.S)
        self.assertGreaterEqual(len(blocks), 5)
        for idx, block in enumerate(blocks):
            proc = subprocess.run([bash, "-n", "-s"], input=block.replace("\r\n", "\n"), capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, f"bash -n failed on block {idx}: {proc.stderr}")

    def test_install_opalservice_powershell_parses(self):
        pwsh = shutil.which("pwsh") or shutil.which("powershell")
        if not pwsh:
            self.skipTest("PowerShell not available")
        script = str(ROOT / "Install-OpalService.ps1").replace("'", "''")
        cmd = ("$e=$null;$t=$null;"
               "[void][System.Management.Automation.Language.Parser]::ParseFile('" + script + "',[ref]$t,[ref]$e);"
               "if($e.Count -gt 0){$e | ForEach-Object { Write-Output $_.Message }; exit 1}")
        proc = subprocess.run([pwsh, "-NoProfile", "-NonInteractive", "-Command", cmd], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_opal_access_shell_blocks_and_powershell_parse(self):
        bash = self._bash()
        if not bash:
            self.skipTest("bash not available")
        text = (ROOT / "Opal-Access.ps1").read_text(encoding="utf8")
        blocks = re.findall(r"@'\r?\n(.*?)\r?\n'@", text, re.S)
        self.assertGreaterEqual(len(blocks), 4)
        for idx, block in enumerate(blocks):
            proc = subprocess.run([bash, "-n", "-s"], input=block.replace("\r\n", "\n"), capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, f"bash -n failed on Opal-Access.ps1 block {idx}: {proc.stderr}")

        pwsh = shutil.which("pwsh") or shutil.which("powershell")
        if not pwsh:
            self.skipTest("PowerShell not available")
        script = str(ROOT / "Opal-Access.ps1").replace("'", "''")
        cmd = ("$e=$null;$t=$null;"
               "[void][System.Management.Automation.Language.Parser]::ParseFile('" + script + "',[ref]$t,[ref]$e);"
               "if($e.Count -gt 0){$e | ForEach-Object { Write-Output $_.Message }; exit 1}")
        proc = subprocess.run([pwsh, "-NoProfile", "-NonInteractive", "-Command", cmd], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_opal_local_json_example_is_valid(self):
        path = ROOT / "opal.local.json.example"
        self.assertTrue(path.is_file(), "opal.local.json.example missing")
        data = json.loads(path.read_text(encoding="utf8"))
        self.assertIsInstance(data, dict)
        expected_keys = {
            "host_key_pin",
            "client_key_pin",
            "lan_source_ip",
            "opal_lan_ip",
            "ssh_dir",
            "key_comment",
            "backup_path",
            "backup_sha256",
            "controller_ip",
            "wlan_id",
        }
        self.assertEqual(set(data.keys()), expected_keys)
        for k, v in data.items():
            self.assertIsInstance(v, str, f"key {k} must be string")

    def _pwsh(self):
        pwsh = shutil.which("pwsh") or shutil.which("powershell")
        if not pwsh:
            self.skipTest("PowerShell not available")
        return pwsh

    def _load_ps_function(self, script_name, func_name):
        """Return a PowerShell snippet that loads only the named function AST without executing the script."""
        script = str(ROOT / script_name).replace("'", "''")
        return (
            f"$e=$null;$t=$null;"
            f"$ast=[System.Management.Automation.Language.Parser]::ParseFile('{script}',[ref]$t,[ref]$e);"
            f"if($e.Count -gt 0){{throw 'parse error'}};"
            f"$fn=$ast.Find({{param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq '{func_name}'}},$true);"
            f"if(-not $fn){{throw 'missing {func_name}'}};"
            f"Invoke-Expression $fn.Extent.Text;"
        )

    def test_assert_ipv4_strict_in_both_scripts(self):
        pwsh = self._pwsh()
        for script_name in ("Install-OpalService.ps1", "Opal-Access.ps1"):
            with self.subTest(script=script_name):
                loader = self._load_ps_function(script_name, "Assert-IPv4")
                ps = loader + (
                    "foreach($ok in @('192.168.8.100','10.0.0.1','0.0.0.0')){ Assert-IPv4 $ok 'ip' };"
                    "foreach($bad in @('256.0.0.1','999.1.1.1','01.2.3.4','192.168.08.1','192.168.8','1.2.3.4.5')){"
                    "  $threw=$false; try{ Assert-IPv4 $bad 'ip' }catch{ $threw=$true };"
                    "  if(-not $threw){ throw ('Accepted invalid IPv4: ' + $bad) }"
                    "};"
                    "Write-Output 'IPV4_OK'"
                )
                proc = subprocess.run([pwsh, "-NoProfile", "-NonInteractive", "-Command", ps], capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn("IPV4_OK", proc.stdout)

    def test_opal_access_rejects_placeholder_key_comment(self):
        pwsh = self._pwsh()
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "opal.local.json"
            cfg_path.write_text(json.dumps({
                "host_key_pin": "SHA256:dummyhostpin",
                "client_key_pin": "SHA256:dummyclientpin",
                "lan_source_ip": "192.168.8.100",
                "opal_lan_ip": "192.168.8.1",
                "ssh_dir": td,
                "key_comment": "REPLACE_WITH_COMMENT",
                "backup_path": str(Path(td) / "backup.tar.gz"),
                "backup_sha256": "A" * 64,
                "controller_ip": "10.0.0.1",
                "wlan_id": "",
            }), encoding="utf8")
            script = str(ROOT / "Opal-Access.ps1")
            proc = subprocess.run(
                [pwsh, "-NoProfile", "-NonInteractive", "-File", script, "-Mode", "Check", "-ConfigPath", str(cfg_path)],
                capture_output=True, text=True,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("key_comment", proc.stdout + proc.stderr)

    def test_install_opalservice_wlan_id_validation(self):
        pwsh = self._pwsh()
        script = str(ROOT / "Install-OpalService.ps1")
        with tempfile.TemporaryDirectory() as td:
            base = {
                "host_key_pin": "SHA256:dummyhostpin",
                "client_key_pin": "SHA256:dummyclientpin",
                "lan_source_ip": "192.168.8.100",
                "opal_lan_ip": "192.168.8.1",
                "ssh_dir": td,
                "key_comment": "opal-unifi-admin",
                "backup_path": str(Path(td) / "backup.tar.gz"),
                "backup_sha256": "A" * 64,
                "controller_ip": "10.0.0.1",
            }
            for bad_id in ("zzzz-invalid", "1234567", "REPLACE_WITH_WLAN_ID"):
                with self.subTest(bad_wlan_id=bad_id):
                    cfg_path = Path(td) / "bad.json"
                    cfg_path.write_text(json.dumps({**base, "wlan_id": bad_id}), encoding="utf8")
                    proc = subprocess.run(
                        [pwsh, "-NoProfile", "-NonInteractive", "-File", script, "-Mode", "Status", "-ConfigPath", str(cfg_path)],
                        capture_output=True, text=True,
                    )
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertIn("wlan_id", proc.stdout + proc.stderr)
            for ok_id in ("", "11111111-1111-4111-8111-111111111111", "65f0a1b2c3d4e5f601234567"):
                with self.subTest(ok_wlan_id=ok_id):
                    cfg_path = Path(td) / "ok.json"
                    cfg_path.write_text(json.dumps({**base, "wlan_id": ok_id}), encoding="utf8")
                    proc = subprocess.run(
                        [pwsh, "-NoProfile", "-NonInteractive", "-File", script, "-Mode", "Status", "-ConfigPath", str(cfg_path)],
                        capture_output=True, text=True,
                    )
                    # Passes wlan_id check and stops at host key pin check before any SSH call.
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertNotIn("wlan_id", proc.stdout + proc.stderr)
                    self.assertIn("Host pin mismatch", proc.stdout + proc.stderr)

    def test_get_validated_public_key_and_symmetric_usage(self):
        pwsh = self._pwsh()
        loader = self._load_ps_function("Opal-Access.ps1", "Get-ValidatedPublicKey")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            valid_pub = td_p / "valid.pub"
            valid_pub.write_text("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDummyBlob== opal-unifi-admin\n", encoding="utf8")
            multi_pub = td_p / "multi.pub"
            multi_pub.write_text(
                "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDummyBlob== opal-unifi-admin\n"
                "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQSecondLine== opal-unifi-admin\n",
                encoding="utf8",
            )
            badfmt_pub = td_p / "badfmt.pub"
            badfmt_pub.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDummy opal-unifi-admin\n", encoding="utf8")
            wrongcmt_pub = td_p / "wrongcmt.pub"
            wrongcmt_pub.write_text("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDummyBlob== other-comment\n", encoding="utf8")
            marker_pub = td_p / "marker.pub"
            marker_pub.write_text("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDummyBlob== __PUBLIC__\n", encoding="utf8")

            def esc(p):
                return str(p).replace("'", "''")

            ps = loader + (
                f"$r = Get-ValidatedPublicKey '{esc(valid_pub)}' 'opal-unifi-admin';"
                f"if($r.Blob -ne 'AAAAB3NzaC1yc2EAAAADAQABAAABAQDummyBlob=='){{throw 'bad blob'}};"
                f"foreach($case in @("
                f"  @('{esc(multi_pub)}','opal-unifi-admin'),"
                f"  @('{esc(badfmt_pub)}','opal-unifi-admin'),"
                f"  @('{esc(wrongcmt_pub)}','opal-unifi-admin'),"
                f"  @('{esc(marker_pub)}','__PUBLIC__')"
                f")){{"
                f"  $threw=$false; try{{ [void](Get-ValidatedPublicKey $case[0] $case[1]) }}catch{{ $threw=$true }};"
                f"  if(-not $threw){{ throw ('Accepted invalid pubkey: ' + $case[0]) }}"
                f"}};"
                f"Write-Output 'PUBKEY_OK'"
            )
            proc = subprocess.run([pwsh, "-NoProfile", "-NonInteractive", "-Command", ps], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("PUBKEY_OK", proc.stdout)

        src = (ROOT / "Opal-Access.ps1").read_text(encoding="utf8")
        self.assertGreaterEqual(src.count('Get-ValidatedPublicKey "$dir\\opal.pub" $keyComment'), 2)
        self.assertIn("awk -v blob='__BLOB__' -v cmt='__KEY_COMMENT__'", src)
        self.assertIn('$(NF-2)=="ssh-rsa" && $(NF-1)==blob && $NF==cmt', src)

    def test_uninstall_snapshot_preservation_markers(self):
        src = (ROOT / "Install-OpalService.ps1").read_text(encoding="utf8")
        self.assertIn("PREINSTALL_SNAPSHOT_REMOVED", src)
        self.assertIn("UNINSTALL_PARTIAL_SNAPSHOT_PRESERVED", src)
        self.assertIn("UNINSTALL_FAILED_MANUAL_RESTORE_REQUIRED", src)
        self.assertIn("_restore_warn=0", src)
        self.assertIn("_leftover=0", src)

    def test_docs_ssh_setup_ps51_portable_and_automated_pin(self):
        for doc_name in ("README.md", "INSTALL-OPAL-UTR.md"):
            with self.subTest(doc=doc_name):
                text = (ROOT / doc_name).read_text(encoding="utf8")
                self.assertNotIn('-N ""', text)
                self.assertIn('-cne $expectedPin', text)
                self.assertIn("known_hosts", text)
                self.assertIn("icacls", text)

    def test_opal_access_rejects_leading_hyphen_key_comment(self):
        pwsh = self._pwsh()
        script = str(ROOT / "Opal-Access.ps1")
        loader = self._load_ps_function("Opal-Access.ps1", "Get-ValidatedPublicKey")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            for bad_cmt in ("-e", "-opal-unifi-admin", "--foo", ".bad", "_bad"):
                with self.subTest(key_comment=bad_cmt):
                    cfg_path = td_p / "cfg.json"
                    cfg_path.write_text(json.dumps({
                        "host_key_pin": "SHA256:dummyhostpin",
                        "client_key_pin": "SHA256:dummyclientpin",
                        "lan_source_ip": "192.168.8.100",
                        "opal_lan_ip": "192.168.8.1",
                        "ssh_dir": td,
                        "key_comment": bad_cmt,
                        "backup_path": str(td_p / "backup.tar.gz"),
                        "backup_sha256": "A" * 64,
                        "controller_ip": "10.0.0.1",
                        "wlan_id": "",
                    }), encoding="utf8")
                    proc = subprocess.run(
                        [pwsh, "-NoProfile", "-NonInteractive", "-File", script, "-Mode", "Check", "-ConfigPath", str(cfg_path)],
                        capture_output=True, text=True,
                    )
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertIn("key_comment", proc.stdout + proc.stderr)

                    pub = td_p / "bad.pub"
                    pub.write_text(f"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDummyBlob== {bad_cmt}\n", encoding="utf8")
                    esc_pub = str(pub).replace("'", "''")
                    esc_cmt = bad_cmt.replace("'", "''")
                    ps = loader + f"Get-ValidatedPublicKey '{esc_pub}' '{esc_cmt}'"
                    proc2 = subprocess.run([pwsh, "-NoProfile", "-NonInteractive", "-Command", ps], capture_output=True, text=True)
                    self.assertNotEqual(proc2.returncode, 0)

    def _msys_path(self, path):
        s = Path(path).as_posix()
        if len(s) >= 2 and s[1] == ":":
            return "/" + s[0].lower() + s[2:]
        return s

    def _write_lf(self, path, text):
        with open(path, "w", encoding="utf8", newline="\n") as fh:
            fh.write(text)

    def test_python_39_compatibility_ast(self):
        for py_name in ("test_agent.py", "verify_backup.py"):
            with self.subTest(file=py_name):
                src = (ROOT / py_name).read_text(encoding="utf8")
                tree = ast.parse(src, filename=py_name, feature_version=(3, 9))
                for node in ast.walk(tree):
                    if isinstance(node, ast.Call):
                        kw_names = {kw.arg for kw in node.keywords if kw.arg}
                        if isinstance(node.func, ast.Attribute) and node.func.attr == "write_text":
                            self.assertNotIn("newline", kw_names, f"{py_name}:{node.lineno} uses Python 3.10+ write_text(newline=...)")
                        if isinstance(node.func, ast.Name) and node.func.id == "zip":
                            self.assertNotIn("strict", kw_names, f"{py_name}:{node.lineno} uses Python 3.10+ zip(strict=...)")

    def test_opal_access_exact_awk_matching_offline(self):
        bash = self._bash()
        if not bash:
            self.skipTest("bash not available")
        src = (ROOT / "Opal-Access.ps1").read_text(encoding="utf8")
        blocks = re.findall(r"@'\r?\n(.*?)\r?\n'@", src, re.S)
        install_blk = next(b for b in blocks if "echo INSTALLED" in b)
        remove_blk = next(b for b in blocks if "echo REMOVED" in b)
        inspect_blk = next(b for b in blocks if "KEY_COUNT=" in b)
        inspect_line = next(l for l in inspect_blk.splitlines() if "KEY_COUNT=" in l)

        target_blob = "AAAAB3TargetBlob=="
        target_cmt = "opal-unifi-admin"
        target_pub = f"ssh-rsa {target_blob} {target_cmt}"

        with tempfile.TemporaryDirectory() as td:
            dropbear_dir = Path(td) / "etc" / "dropbear"
            dropbear_dir.mkdir(parents=True)
            auth_file = dropbear_dir / "authorized_keys"
            root_posix = Path(td).as_posix()

            # 1. Remove must remove ONLY the exact target line (blob + comment, uncommented).
            initial_lines = [
                f"# ssh-rsa {target_blob} {target_cmt}",
                "ssh-rsa AAAAB3Other1== opal-unifi-admin-2",
                "ssh-rsa AAAAB3Other2== my-opal-unifi-admin",
                f"ssh-rsa AAAAB3DifferentBlob== {target_cmt}",
                f'no-port-forwarding,command="true" {target_pub}',
            ]
            auth_file.write_text("\n".join(initial_lines) + "\n", encoding="utf8")

            rm_script = (
                "set -eu\n"
                + remove_blk
                .replace("/etc/dropbear/authorized_keys", f"{root_posix}/etc/dropbear/authorized_keys")
                .replace("__BLOB__", target_blob)
                .replace("__KEY_COMMENT__", target_cmt)
            )
            proc = subprocess.run([bash, "-s"], input=rm_script, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("REMOVED", proc.stdout)
            remaining = auth_file.read_text(encoding="utf8").splitlines()
            self.assertEqual(remaining, initial_lines[:-1])

            # Second Remove must fail with exit 25 (0 exact matches remaining).
            proc2 = subprocess.run([bash, "-s"], input=rm_script, capture_output=True, text=True)
            self.assertEqual(proc2.returncode, 25, proc2.stdout + proc2.stderr)

            # 2. Inspect KEY_COUNT counts only uncommented ssh-rsa entries with exact comment.
            insp_script = (
                "set -eu\n"
                + inspect_line
                .replace("/etc/dropbear/authorized_keys", f"{root_posix}/etc/dropbear/authorized_keys")
                .replace("__KEY_COMMENT__", target_cmt)
                + "\n"
            )
            proc_insp = subprocess.run([bash, "-s"], input=insp_script, capture_output=True, text=True)
            self.assertEqual(proc_insp.returncode, 0, proc_insp.stdout + proc_insp.stderr)
            self.assertEqual(proc_insp.stdout.strip(), "KEY_COUNT=1")

            # 3. Install ignores commented lines and near-match comments, installs cleanly.
            auth_file.write_text(
                "\n".join([
                    f"# ssh-rsa {target_blob} {target_cmt}",
                    "ssh-rsa AAAAB3Other1== opal-unifi-admin-2",
                    "ssh-rsa AAAAB3Other2== my-opal-unifi-admin",
                ]) + "\n",
                encoding="utf8",
            )
            inst_script = (
                "set -eu\n"
                "opkg() { echo 'Version: 2019.78-2'; }\n"
                + install_blk
                .replace("/etc/dropbear", f"{root_posix}/etc/dropbear")
                .replace("__LAN_SOURCE_IP__", "192.168.8.100")
                .replace("__OPAL_LAN_IP__", "192.168.8.1")
                .replace("__KEY_COMMENT__", target_cmt)
                .replace("__PUBLIC__", target_pub)
                .replace("__BLOB__", target_blob)
            )
            proc_inst = subprocess.run([bash, "-s"], input=inst_script, capture_output=True, text=True)
            self.assertEqual(proc_inst.returncode, 0, proc_inst.stdout + proc_inst.stderr)
            self.assertIn("INSTALLED", proc_inst.stdout)

            # 4. Install detects duplicate when same blob or same comment is present uncommented.
            proc_dup = subprocess.run([bash, "-s"], input=inst_script, capture_output=True, text=True)
            self.assertEqual(proc_dup.returncode, 24, proc_dup.stdout + proc_dup.stderr)
            self.assertIn("DUPLICATE", proc_dup.stdout)

    def test_uninstall_three_way_outcomes_offline_simulation(self):
        bash = self._bash()
        if not bash:
            self.skipTest("bash not available")
        src = (ROOT / "Install-OpalService.ps1").read_text(encoding="utf8")
        blocks = re.findall(r"@'\r?\n(.*?)\r?\n'@", src, re.S)
        header_blk = next(b for b in blocks if "snapshot_digest()" in b)
        install_snap_blk = next(b for b in blocks if "manifest_complete=1" in b)
        uninst_blk = next(b for b in blocks if "UNINSTALL_PARTIAL_SNAPSHOT_PRESERVED" in b)

        m_dig = re.search(r"(snapshot_digest\(\)\s*\{.*?\n\})", header_blk, re.S)
        self.assertIsNotNone(m_dig)
        snapshot_digest_fn = m_dig.group(1)

        def run_sim(
            *,
            fail_uci_show=False,
            keep_leftover=False,
            mismatch_ports=False,
            fail_after_router=False,
            remove_manifest=False,
            truncate_manifest=False,
            drop_radio0_digest=False,
            remove_vlan_ports=False,
            corrupt_vlan_ports=False,
            remove_radio0=False,
            remove_radio1=False,
            truncate_radio0=False,
            truncate_radio1=False,
            corrupt_radio0_1char=False,
            non_scalar_list=False,
            keep_managed_isolate=False,
        ):
            with tempfile.TemporaryDirectory() as td:
                td_p = Path(td)
                root = self._msys_path(td_p)
                for rel in ("etc/init.d", "etc/hotplug.d/iface", "etc/config",
                            "usr/lib/opal-unifi", "usr/lib/lua/luci/controller",
                            "usr/lib/lua/luci/model/cbi", "usr/lib/lua/luci/view/opal_unifi",
                            "tmp/luci-modulecache", "bin"):
                    (td_p / rel).mkdir(parents=True, exist_ok=True)
                for svc in ("opal-unifi", "network", "dnsmasq", "firewall"):
                    p = td_p / "etc/init.d" / svc
                    self._write_lf(p, "#!/bin/sh\nexit 0\n")
                    os.chmod(p, 0o755)

                uci_db = td_p / "uci_db.txt"
                # Pre-install stock UCI state (uses 'sae' to distinguish from post-install 'psk2')
                self._write_lf(
                    uci_db,
                    "\n".join([
                        "network.vlan_lan.ports=1 2 5t",
                        "wireless.default_radio0=wifi-iface",
                        "wireless.default_radio0.ssid=Opal's 2G",
                        "wireless.default_radio0.encryption=sae",
                        "wireless.default_radio1=wifi-iface",
                        "wireless.default_radio1.ssid=Opal-5G",
                        "wireless.default_radio1.encryption=sae",
                    ]) + "\n",
                )

                uci_stub = td_p / "bin/uci"
                self._write_lf(
                    uci_stub,
                    "#!/bin/sh\n"
                    f"DB='{root}/uci_db.txt'\n"
                    'if [ "$1" = "-q" ]; then shift; fi\n'
                    'cmd=$1; shift\n'
                    'case "$cmd" in\n'
                    '  show)\n'
                    f'    if [ "{1 if fail_uci_show else 0}" = "1" ] && [ "$1" = "network" ]; then exit 1; fi\n'
                    '    awk -v pref="$1" \'\n'
                    '      index($0, pref "=") == 1 { print $0; next }\n'
                    '      index($0, pref ".") == 1 {\n'
                    '        eq = index($0, "=")\n'
                    '        k = substr($0, 1, eq - 1)\n'
                    '        v = substr($0, eq + 1)\n'
                    '        gsub(/\\047/, "\\047\\\\\\047\\047", v)\n'
                    '        printf "%s=\\047%s\\047\\n", k, v\n'
                    '      }\n'
                    '    \' "$DB"\n'
                    '    exit 0\n'
                    '    ;;\n'
                    '  get)\n'
                    '    if [ "${MISMATCH_PORTS:-0}" = "1" ] && [ "$1" = "network.vlan_lan.ports" ]; then echo "1 5t"; exit 0; fi\n'
                    '    line=$(grep "^$1=" "$DB" 2>/dev/null | tail -n 1 || true)\n'
                    '    [ -n "$line" ] || exit 1\n'
                    '    printf "%s\\n" "${line#*=}"\n'
                    '    exit 0\n'
                    '    ;;\n'
                    '  set)\n'
                    '    k=${1%%=*}; v=${1#*=}\n'
                    '    grep -v "^$k=" "$DB" > "$DB.tmp" 2>/dev/null || true\n'
                    '    printf "%s=%s\\n" "$k" "$v" >> "$DB.tmp"\n'
                    '    mv "$DB.tmp" "$DB"\n'
                    '    exit 0\n'
                    '    ;;\n'
                    '  delete)\n'
                    f'    if [ "{1 if keep_leftover else 0}" = "1" ] && [ "$1" = "network.unifi_v2" ]; then exit 0; fi\n'
                    f'    if [ "{1 if keep_managed_isolate else 0}" = "1" ] && [ "$1" = "wireless.default_radio0.isolate" ]; then exit 0; fi\n'
                    '    grep -v "^$1=" "$DB" > "$DB.tmp" 2>/dev/null || true\n'
                    '    mv "$DB.tmp" "$DB"\n'
                    '    exit 0\n'
                    '    ;;\n'
                    '  commit) exit 0 ;;\n'
                    'esac\n',
                )
                for name, body in (
                    ("pgrep", "#!/bin/sh\nexit 1\n"),
                    ("wifi", "#!/bin/sh\nexit 0\n"),
                    ("sleep", "#!/bin/sh\nexit 0\n"),
                ):
                    p = td_p / "bin" / name
                    self._write_lf(p, body)
                    os.chmod(p, 0o755)
                os.chmod(uci_stub, 0o755)

                # Step 1: Run the REAL Install preinstall-uci capture block
                cap_rewritten = (
                    install_snap_blk
                    .replace("/etc/", f"{root}/etc/")
                    .replace("/usr/", f"{root}/usr/")
                    .replace("/tmp/", f"{root}/tmp/")
                )
                cap_harness = (
                    "set -eu\n"
                    f'export PATH="{root}/bin:$PATH"\n'
                    "check_router() { return 0; }\n"
                    + snapshot_digest_fn + "\n"
                    + cap_rewritten
                )
                cap_proc = subprocess.run([bash, "-s"], input=cap_harness, capture_output=True, text=True)
                self.assertEqual(cap_proc.returncode, 0, cap_proc.stdout + cap_proc.stderr)
                self._write_lf(td_p / "etc/opal-unifi/state.json", "{}\n")

                # Step 2: Simulate post-install agent UCI mutations
                self._write_lf(
                    uci_db,
                    "\n".join([
                        "network.vlan_lan.ports=1 5t",
                        "network.unifi_v2=interface",
                        "wireless.default_radio0=wifi-iface",
                        "wireless.default_radio0.ssid=UniFi-Home",
                        "wireless.default_radio0.encryption=psk2",
                        "wireless.default_radio0.isolate=1",
                        "wireless.default_radio1=wifi-iface",
                        "wireless.default_radio1.ssid=UniFi-Home",
                        "wireless.default_radio1.encryption=psk2",
                    ]) + "\n",
                )

                # Step 3: Inject requested snapshot/manifest faults
                snap_dir = td_p / "etc/opal-unifi/preinstall-uci"
                mf_path = snap_dir / "manifest"
                r0_path = snap_dir / "default_radio0.uci"
                r1_path = snap_dir / "default_radio1.uci"
                vp_path = snap_dir / "vlan_lan_ports"

                if truncate_radio0:
                    # Truncated right after ssid, losing encryption='sae'
                    self._write_lf(
                        r0_path,
                        "wireless.default_radio0=wifi-iface\nwireless.default_radio0.ssid='Opal'\\''s 2G'\n",
                    )
                if truncate_radio1:
                    # Exact v2.0.4 GPT-6.3-Astra repro: radio1 truncated after ssid; radio0 MUST NOT flip to 'sae'
                    self._write_lf(
                        r1_path,
                        "wireless.default_radio1=wifi-iface\nwireless.default_radio1.ssid='Opal-5G'\n",
                    )
                if corrupt_radio0_1char:
                    r0_txt = r0_path.read_text(encoding="utf8")
                    self._write_lf(r0_path, r0_txt.replace("Opal", "OpXl", 1))
                if non_scalar_list:
                    r0_txt = r0_path.read_text(encoding="utf8") + "wireless.default_radio0.maclist='aa:bb' 'cc:dd'\n"
                    self._write_lf(r0_path, r0_txt)
                    # Re-seal digest so pre-validation specifically tests uci_decode_scalar rejection
                    import hashlib
                    raw_b = r0_path.read_bytes()
                    new_dig = f"{hashlib.md5(raw_b).hexdigest()}:{len(raw_b)}"
                    mf_txt = re.sub(r"^default_radio0_digest=.*$", f"default_radio0_digest={new_dig}", mf_path.read_text(encoding="utf8"), flags=re.M)
                    self._write_lf(mf_path, mf_txt)
                if corrupt_vlan_ports:
                    self._write_lf(vp_path, "1 2\n")
                if remove_vlan_ports and vp_path.exists():
                    vp_path.unlink()
                if remove_radio0 and r0_path.exists():
                    r0_path.unlink()
                if remove_radio1 and r1_path.exists():
                    r1_path.unlink()
                if truncate_manifest:
                    mf_lines = [l for l in mf_path.read_text(encoding="utf8").splitlines() if l != "manifest_complete=1"]
                    self._write_lf(mf_path, "\n".join(mf_lines) + "\n")
                if drop_radio0_digest:
                    mf_lines = [l for l in mf_path.read_text(encoding="utf8").splitlines() if not l.startswith("default_radio0_digest=")]
                    self._write_lf(mf_path, "\n".join(mf_lines) + "\n")
                if remove_manifest and mf_path.exists():
                    mf_path.unlink()

                # Step 4: Run the REAL Uninstall block
                rewritten = (
                    uninst_blk
                    .replace("/etc/", f"{root}/etc/")
                    .replace("/usr/", f"{root}/usr/")
                    .replace("/tmp/", f"{root}/tmp/")
                )
                harness = (
                    "set -eu\n"
                    f'export PATH="{root}/bin:$PATH"\n'
                    f'export MISMATCH_PORTS="{1 if mismatch_ports else 0}"\n'
                    "_cr_calls=0\n"
                    "check_router() {\n"
                    "  _cr_calls=$((_cr_calls + 1))\n"
                    f'  if [ "{1 if fail_after_router else 0}" = "1" ] && [ "$_cr_calls" -ge 2 ]; then return 1; fi\n'
                    "  return 0\n"
                    "}\n"
                    + snapshot_digest_fn + "\n"
                    + rewritten
                )
                proc = subprocess.run([bash, "-s"], input=harness, capture_output=True, text=True)
                return (
                    proc.returncode,
                    proc.stdout,
                    proc.stderr,
                    snap_dir.exists(),
                    (td_p / "etc/opal-unifi/state.json").exists(),
                    uci_db.read_text(encoding="utf8"),
                )

        # 1. Clean complete Install-snapshot -> Uninstall -> exit 0, PREINSTALL_SNAPSHOT_REMOVED, UNINSTALLED_OK.
        rc, out, err, snap_exists, state_exists, db_final = run_sim()
        self.assertEqual(rc, 0, out + err)
        self.assertIn("AFTER_OK", out)
        self.assertIn("PREINSTALL_SNAPSHOT_REMOVED", out)
        self.assertIn("UNINSTALLED_OK", out)
        self.assertNotIn("UNINSTALL_PARTIAL_SNAPSHOT_PRESERVED", out)
        self.assertFalse(snap_exists)
        self.assertFalse(state_exists)
        self.assertIn("network.vlan_lan.ports=1 2 5t\n", db_final)
        self.assertIn("wireless.default_radio0.ssid=Opal's 2G\n", db_final)
        self.assertIn("wireless.default_radio0.encryption=sae\n", db_final)
        self.assertIn("wireless.default_radio1.ssid=Opal-5G\n", db_final)
        self.assertIn("wireless.default_radio1.encryption=sae\n", db_final)
        self.assertNotIn("wireless.default_radio0.isolate=", db_final)

        # 2. Partial uninstall cases (exit 34 + UNINSTALL_PARTIAL_SNAPSHOT_PRESERVED, NO UNINSTALLED_OK).
        #    When global Phase 1 pre-validation fails, NEITHER radio0 NOR radio1 NOR vlan_lan.ports may be mutated!
        partial_cases = (
            ("truncated_radio0_after_ssid", {"truncate_radio0": True}, True),
            ("truncated_radio1_after_ssid", {"truncate_radio1": True}, True),
            ("corrupted_radio0_1char", {"corrupt_radio0_1char": True}, True),
            ("truncated_manifest_no_sentinel", {"truncate_manifest": True}, True),
            ("missing_radio0_digest", {"drop_radio0_digest": True}, True),
            ("corrupted_vlan_lan_ports", {"corrupt_vlan_ports": True}, True),
            ("missing_radio0_snapshot", {"remove_radio0": True}, True),
            ("all_snapshots_missing", {"remove_manifest": True, "remove_vlan_ports": True, "remove_radio0": True, "remove_radio1": True}, True),
            ("missing_vlan_lan_ports", {"remove_vlan_ports": True}, True),
            ("missing_manifest", {"remove_manifest": True}, True),
            ("non_scalar_uci_list", {"non_scalar_list": True}, True),
            ("lingering_managed_option", {"keep_managed_isolate": True}, False),
            ("uci_show_error", {"fail_uci_show": True}, False),
            ("uci_leftover", {"keep_leftover": True}, False),
            ("snapshot_mismatch", {"mismatch_ports": True}, False),
        )
        for label, kw, must_be_untouched in partial_cases:
            with self.subTest(partial_case=label):
                rc, out, err, snap_exists, state_exists, db_final = run_sim(**kw)
                self.assertEqual(rc, 34, out + err)
                self.assertIn("AFTER_OK", out)
                self.assertIn("UNINSTALL_PARTIAL_SNAPSHOT_PRESERVED", out)
                self.assertNotIn("UNINSTALLED_OK", out)
                self.assertNotIn("PREINSTALL_SNAPSHOT_REMOVED", out)
                self.assertTrue(snap_exists)
                self.assertFalse(state_exists)
                if must_be_untouched:
                    self.assertIn("network.vlan_lan.ports=1 5t\n", db_final)
                    self.assertIn("wireless.default_radio0.encryption=psk2\n", db_final)
                    self.assertIn("wireless.default_radio1.encryption=psk2\n", db_final)
                    self.assertNotIn("wireless.default_radio0.encryption=sae\n", db_final)
                    self.assertNotIn("wireless.default_radio1.encryption=sae\n", db_final)

        # 3. Hard failure (check_router after fails) -> exit 31, UNINSTALL_FAILED_MANUAL_RESTORE_REQUIRED.
        rc, out, err, snap_exists, _, _ = run_sim(fail_after_router=True)
        self.assertEqual(rc, 31, out + err)
        self.assertIn("UNINSTALL_FAILED_MANUAL_RESTORE_REQUIRED", out)
        self.assertNotIn("UNINSTALLED_OK", out)
        self.assertTrue(snap_exists)

    def test_install_and_status_check_table1001_blackhole(self):
        bash = self._bash()
        if not bash:
            self.skipTest("bash not available")
        src = (ROOT / "Install-OpalService.ps1").read_text(encoding="utf8")
        self.assertIn("check_table1001_blackhole()", src)
        self.assertGreaterEqual(src.count("check_table1001_blackhole"), 3)
        self.assertIn("TABLE1001_BLACKHOLE_MISSING_WARN", src)
        self.assertIn("Write-Warning", src)

        m = re.search(r"(check_table1001_blackhole\(\)\s*\{.*?\n\})", src, re.S)
        self.assertIsNotNone(m)
        fn_def = m.group(1)

        for label, ip_out, expected in (
            ("present", "blackhole default proto static metric 254\n", "TABLE1001_BLACKHOLE_OK"),
            ("missing", "10.99.0.0/24 dev wgclient1 scope link\n", "TABLE1001_BLACKHOLE_MISSING_WARN"),
        ):
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as td:
                    ip_stub = Path(td) / "ip"
                    self._write_lf(ip_stub, f"#!/bin/sh\nprintf '%s' {json.dumps(ip_out)}\n")
                    os.chmod(ip_stub, 0o755)
                    script = f'set -eu\nexport PATH="{self._msys_path(td)}:$PATH"\n{fn_def}\ncheck_table1001_blackhole\n'
                    proc = subprocess.run([bash, "-s"], input=script, capture_output=True, text=True)
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    self.assertEqual(proc.stdout.strip(), expected)

    def test_readme_and_qualification_test_count_matches_actual(self):
        actual = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]).countTestCases()
        expected_str = f"Ran {actual} tests ... OK"
        for doc_name in ("README.md", "QUALIFICATION-OPAL-V2.md"):
            with self.subTest(doc=doc_name):
                text = (ROOT / doc_name).read_text(encoding="utf8")
                self.assertIn(expected_str, text)


if __name__ == "__main__":
    unittest.main()
