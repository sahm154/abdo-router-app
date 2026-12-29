#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Probe Zyxel VMG3625-T50B DAL for TX/RX byte counters.
Field NAMES only: never prints values, MACs, IPs, SSIDs or passwords.
Reuses login/crypto from router-iphone.py sitting next to this file."""
import importlib.util, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    "router_iphone", os.path.join(HERE, "router-iphone.py"))
R = importlib.util.module_from_spec(spec); spec.loader.exec_module(R)

OIDS = [
 # known on this firmware / app
 "lanhosts","status","cardpage_status","traffic_status","wan","wlan","lan",
 "qos_classification","qos_queue","nat_session","dhcp_client","firewall_acl",
 # interface totals guesses (WAN/LAN/WLAN/DSL)
 "wan_traffic","lan_traffic","wlan_traffic","interface_stats","InterfaceStats",
 "traffic","eth_info","EthInfo","wan_info","WANInfo","lan_info","wlan_info",
 "WLanInfo","LanHostInfo","nat_status","wan_status","lan_status","wlan_status",
 "dsl_status","xdsl_status","dsl_info","broadband","ethwan","wan_interface",
 "statistics","stats","interface_statistics","port_stats","eth_stats",
 "wlan_station_status","wlan_station","station_status","wifi_station_status",
 "wlan_table","host_stats","client_stats","device_stats","usage","data_usage",
 # TR-181 style
 "Device.IP.Interface","Device.Ethernet.Interface","Device.PPP.Interface",
 "Device.WiFi.AccessPoint","Device.WiFi.SSID","Device.WiFi.Radio",
 "Device.Hosts.Host","Device.DSL.Line","Device.DSL.Channel",
 "Device.WiFi.AccessPoint.AssociatedDevice","Device.IP.Interface.Stats",
 "Device.Ethernet.Interface.Stats","Device.PPP.Interface.Stats",
 "Device.WiFi.AccessPoint.Stats","Device.WiFi.SSID.Stats",
]
COUNTER = re.compile(r"(byte|octet|tx|rx|sent|received|transmit|upload|download|"
                     r"packets?(sent|received|tx|rx)|inbytes|outbytes)", re.I)
SECRET = re.compile(r"(pass|psk|key|secret|token|ssid|mac|address|username|account)", re.I)

def counter_paths(obj, prefix="", out=None, depth=0):
    if out is None: out = set()
    if depth > 7: return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{prefix}.{k}" if prefix else str(k)
            if COUNTER.search(str(k)) and not SECRET.search(str(k)):
                out.add(p)
            counter_paths(v, p, out, depth + 1)
    elif isinstance(obj, list):
        for v in obj: counter_paths(v, prefix + "[]", out, depth + 1)
    return out

def has_mac(obj, depth=0):
    if depth > 7: return False
    if isinstance(obj, dict):
        return any(R._mac_of(obj) or has_mac(v, depth + 1) for v in obj.values()) \
            if obj else False
    if isinstance(obj, list):
        return any(has_mac(v, depth + 1) for v in obj)
    return False

def main():
    saved = R.load_saved_login()
    if not saved:
        print("مفيش بيانات دخول محفوظة. شغّل router-iphone.py وسجّل دخول مرة الأول.")
        return 1
    c = R.ZyxelClient(saved["host"])
    c.login(saved["user"], saved["pass"])  # never printed
    print("=== TX/RX probe: أسماء الحقول بس، من غير قيم ===")
    hits = 0
    try:
        for oid in OIDS:
            try:
                res = c.dal_get(oid, timeout=2, retry=False)
            except Exception as e:
                print(f"{oid}: error {type(e).__name__}"); continue
            paths = sorted(counter_paths(res))
            result = res.get("result", "?") if isinstance(res, dict) else "?"
            tag = " +MAC(per-device?)" if paths and has_mac(res) else ""
            if paths:
                hits += 1
                print(f"{oid}: {result}{tag}")
                for p in paths: print(f"    {p}")
            else:
                print(f"{oid}: {result} (no counter fields)")
    finally:
        c.logout()
    print(f"=== done: {hits}/{len(OIDS)} OIDs فيها حقول عدّادات ===")
    print("انسخ النتيجة كلها وابعتها، مفيهاش قيم ولا كلمات مرور.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
