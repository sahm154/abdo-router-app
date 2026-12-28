#!/usr/bin/env python3
"""Mock Zyxel router + end-to-end API test. Run: python3 test_mock.py"""
import base64, json, os, subprocess, sys, tempfile, threading, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import importlib.util; spec=importlib.util.spec_from_file_location("S", os.path.join(os.path.dirname(os.path.abspath(__file__)),"router-iphone.py")); S=importlib.util.module_from_spec(spec); spec.loader.exec_module(S)

# --- generate RSA key with openssl, parse n/e/d for mock decryption ---
tmp = tempfile.mkdtemp()
subprocess.run(["openssl","genrsa","-out",tmp+"/k.pem","2048"],capture_output=True,check=True)
subprocess.run(["openssl","rsa","-in",tmp+"/k.pem","-pubout","-out",tmp+"/p.pem"],
               capture_output=True,check=True)
txt = subprocess.run(["openssl","rsa","-in",tmp+"/k.pem","-text","-noout"],
                     capture_output=True,text=True,check=True).stdout
def grab(label, nxt):
    part = txt.split(label)[1].split(nxt)[0]
    hexs = "".join(c for c in part if c in "0123456789abcdef:")
    return int(hexs.replace(":",""),16)
N = grab("modulus:","publicExponent"); D = grab("privateExponent:","prime1")
PUB_PEM = open(tmp+"/p.pem").read()

STATE = {"aes": None, "counters": 1000, "blocked": [], "queues": [], "classes": [],
         "logins": 0, "logouts": 0, "busy_once": True, "stale_once": False,
         "wifi": {"Index":1,"SSID":"HomeWiFi","OperatingFrequencyBand":"2.4GHz",
                   "Security":{"KeyPassphrase":"****","ModeEnabled":"WPA2-Personal"}},
         "reboots": 0, "host_blocked": False,
         "pppoe": {"index":1,"Name":"IPoE/PPPoE","pppUsername":"old@isp","pppPassword":"****",
                   "MaxMTUSize":1492,"VLANID":0,"VLANEnable":False,"vpivci":"8/35",
                   "Encapsulation":"PPPoE","Mode":"Routing","Type":"IPoE"}}
def enc(obj):
    iv = os.urandom(32)
    ct = S.aes_cbc_encrypt(STATE["aes"], iv[:16], json.dumps(obj).encode())
    return json.dumps({"content":base64.b64encode(ct).decode(),
                       "iv":base64.b64encode(iv).decode()}).encode()
def dec(body):
    o = json.loads(body)
    return json.loads(S.aes_cbc_decrypt(STATE["aes"], base64.b64decode(o["iv"])[:16],
                                        base64.b64decode(o["content"])))

class Mock(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def reply(self, body):
        self.send_response(200); self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(body))); self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        if self.path == "/getRSAPublickKey":
            return self.reply(json.dumps({"RSAPublicKey":PUB_PEM}).encode())
        oid = self.path.split("oid=")[1].split("&")[0]
        if STATE["stale_once"] and oid == "lanhosts":
            STATE["stale_once"] = False
            return self.reply(enc({"result":"ZCFG_SESSION_TIMEOUT"}))
        c = STATE["counters"]; STATE["counters"] += 500_000_000  # +0.5GB per read
        data = {
          "lanhosts":{"result":"ZCFG_SUCCESS","Object":[{"IPAddress":"192.168.1.5",
            "HostName":"iPhone","PhysAddress":"11:22:33:44:55:66","Active":True,"Internet_Blocking_Enable":STATE["host_blocked"]}]},
          "Device.WiFi.AccessPoint.AssociatedDevice":{"result":"ZCFG_SUCCESS",
            "Object":[{"MACAddress":"11:22:33:44:55:66",
                       "Stats":{"BytesSent":c//2,"BytesReceived":c}}]},
          "Device.IP.Interface":{"result":"ZCFG_SUCCESS","Object":[{"Alias":"ppp0",
            "Stats":{"BytesSent":c,"BytesReceived":c*2}}]},
          "status":{"result":"ZCFG_SUCCESS","Object":[{"ModelName":"VMG3625-T50B"}]},
          "firewall_acl":{"result":"ZCFG_SUCCESS","Object":STATE["blocked"]},
          "qos_queue":{"result":"ZCFG_SUCCESS","Object":STATE["queues"] or
            [{"Index":0,"Name":"Default","RateLimit":0,"Priority":1,"Interface":"LAN"}]},
          "qos_classifier":{"result":"ZCFG_SUCCESS","Object":STATE["classes"] or
            [{"Index":0,"Name":"DefaultC","DestMACAddress":"","QueueIndex":0}]},
          "wan":{"result":"ZCFG_SUCCESS","Object":[STATE["pppoe"]]},
          "Device.WiFi.SSID":{"result":"ZCFG_SUCCESS","Object":[STATE["wifi"]]},
          "cardpage_status":{"result":"ZCFG_SUCCESS","Object":[{"SSID":"HomeWiFi","DownstreamCurrRate":30720,"UpstreamCurrRate":5120,"WanLanInfo":[
            {"Name":"ppp0","X_ZYXEL_Type":"WAN","Stats":{"BytesSent":c,"BytesReceived":c*2}}],
            "LanInfo":[{"Name":"LAN1","Stats":{"BytesSent":1,"BytesReceived":2}}]}]},
        }.get(oid, {"result":"ZCFG_FAIL"})
        return self.reply(enc(data))
    def do_POST(self): self.write()
    def do_PUT(self): self.write()
    def do_DELETE(self): self.write()
    def write(self):
        body = self.rfile.read(int(self.headers.get("Content-Length",0)))
        if self.path == "/UserLogin":
            if STATE["busy_once"]:
                STATE["busy_once"] = False
                return self.reply(b"Already logged in")  # plain-text busy reply
            STATE["logins"] += 1
            o = json.loads(body)
            em = pow(int.from_bytes(base64.b64decode(o["key"]),"big"), D, N)
            em = em.to_bytes((N.bit_length()+7)//8,"big")
            STATE["aes"] = base64.b64decode(em.split(b"\x00",2)[2])
            plain = dec(body)
            assert plain["Input_Account"] == "admin"
            assert base64.b64decode(plain["Input_Passwd"]) == b"secret123"
            return self.reply(enc({"result":"ZCFG_SUCCESS","sessionkey":"sk1"}))
        if "/cgi-bin/Reboot" in self.path:
            STATE["reboots"] += 1; return self.reply(b"{}")
        if "UserLogout" in self.path:
            STATE["logouts"] += 1; return self.reply(b"{}")
        oid = self.path.split("oid=")[1].split("&")[0]
        data = dec(body) if body else {}
        idx = int(self.path.split("Index=")[1]) if "Index=" in self.path else None
        if oid == "lanhosts" and self.command == "PUT":
            assert "Internet_Blocking_Enable" in data, data
            STATE["host_blocked"] = bool(data["Internet_Blocking_Enable"])
        if oid == "firewall_acl" and self.command == "POST":
            return self.reply(enc({"result":"ZCFG_INVALID_PARAM_VALUE","sessionkey":"sk1"}))  # real VMG3625
        if oid == "firewall_acl" and self.command == "DELETE":
            STATE["blocked"] = [r for r in STATE["blocked"] if r["Index"] != idx]
        if oid == "qos_queue" and self.command == "POST":
            data["Index"] = len(STATE["queues"]) + 1; STATE["queues"].append(data)
        if oid == "qos_queue" and self.command == "DELETE":
            STATE["queues"] = [q for q in STATE["queues"] if q["Index"] != idx]
        if oid == "qos_classifier" and self.command == "POST":
            data["Index"] = len(STATE["classes"]) + 1; STATE["classes"].append(data)
        if oid == "qos_classifier" and self.command == "DELETE":
            STATE["classes"] = [q for q in STATE["classes"] if q["Index"] != idx]
        if oid == "wan" and self.command == "PUT":
            STATE["pppoe"] = data
        if oid == "Device.WiFi.SSID" and self.command == "PUT":
            STATE["wifi"] = data
        return self.reply(enc({"result":"ZCFG_SUCCESS","sessionkey":"sk1"}))

mock = ThreadingHTTPServer(("127.0.0.1",0), Mock)
threading.Thread(target=mock.serve_forever,daemon=True).start()
S.APP.ledger = S.Ledger(os.path.join(tmp,"ledger.json"))
S.LOGIN_FILE = os.path.join(tmp,"router-login.json")
app = ThreadingHTTPServer(("127.0.0.1",0), S.Handler)
threading.Thread(target=app.serve_forever,daemon=True).start()
BASE = f"http://127.0.0.1:{app.server_address[1]}"
cookie = ""
def api(path, data=None):
    global cookie
    req = urllib.request.Request(BASE+path, method="POST" if data is not None else "GET",
        data=json.dumps(data).encode() if data is not None else None,
        headers={"Content-Type":"application/json","Cookie":cookie})
    try:
        with urllib.request.urlopen(req) as r:
            if r.headers.get("Set-Cookie"): cookie = r.headers["Set-Cookie"].split(";")[0]
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())

# RSA parse/encrypt roundtrip against openssl key
n,e = S.rsa_parse_pubkey(base64.b64decode("".join(PUB_PEM.splitlines()[1:-1])))
assert n == N and e == 65537
em = pow(int.from_bytes(S.rsa_encrypt(n,e,b"hello"),"big"),D,N).to_bytes(256,"big")
assert em.endswith(b"\x00hello")

code,j = api("/api/login",{"host":f"127.0.0.1:{mock.server_address[1]}",
                           "user":"admin","pass":"secret123"})
assert code == 200 and j["model"] == "VMG3625-T50B", (code,j)
assert j.get("token"), j  # token persisted in localStorage by UI
assert STATE["logins"] >= 1 and STATE["logouts"] <= STATE["logins"], STATE  # held; 1 forced clear of busy session ok
STATE["stale_once"] = True  # session dies mid-fetch (iOS suspend): auto re-login
code,j = api("/api/devices"); assert code == 200, j
d = j["devices"][0]; assert d["name"]=="iPhone" and not d["blocked"]
assert d["usage"]["all"] == 0, d["usage"]          # first sighting = baseline
code,j = api("/api/devices")
assert j["devices"][0]["usage"]["all"] > 0, j["devices"][0]["usage"]  # delta counted
assert j["wan"]["all"] > 0
cookie = ""  # internal browser reload loses cookie: saved-login auto-restore
code,j = api("/api/devices"); assert code == 200 and j["devices"], (code,j)
code,j = api("/api/block",{"mac":d["mac"],"blocked":True}); assert code==200,j
code,j = api("/api/devices"); assert j["devices"][0]["blocked"] is True
code,j = api("/api/block",{"mac":d["mac"],"blocked":False}); assert code==200,j
code,j = api("/api/devices"); assert j["blocked"] == [], j["blocked"]  # empty state
assert j["line"]["ssid"]=="HomeWiFi" and j["line"]["down"]==30720, j["line"]
STATE["blocked"].append({"Enable":True,"Name":"RouterBlock-223344556677","Target":"Drop",
    "MACAddress":"22:33:44:55:66:77","Index":7,"Order":1})  # offline device rule
code,j = api("/api/devices")
assert len(j["blocked"])==1 and j["blocked"][0]["online"] is False, j["blocked"]
code,j = api("/api/block",{"mac":"22:33:44:55:66:77","index":7,"blocked":False}); assert code==200,j
code,j = api("/api/devices"); assert j["blocked"] == [], j["blocked"]
code,j = api("/api/limit",{"mac":d["mac"],"ip":d["ip"],"down":10,"up":5})
assert code==200, j
assert any(q["RateLimit"]==10000 for q in STATE["queues"]), STATE["queues"]
code,j = api("/api/pppoe"); assert j["interfaces"][0]["user"]=="old@isp", j
code,j = api("/api/pppoe",{"index":0,"user":"new@isp2","pass":"pw2","vlan":20,
                           "mtu":1480,"vpi":None,"vci":None})  # no confirm
assert code == 400, (code,j)
code,j = api("/api/pppoe",{"index":0,"user":"new@isp2","pass":"pw2","vlan":20,
                           "mtu":1480,"vpi":None,"vci":None,"confirm":True})
assert code==200, j
assert STATE["pppoe"]["pppUsername"]=="new@isp2" and STATE["pppoe"]["MaxMTUSize"]==1480
assert STATE["pppoe"]["vpivci"]=="8/35" and STATE["pppoe"]["VLANID"]==20

# Wi-Fi + reboot: discovery, masked password never sent, confirm required
code,j = api("/api/wifi"); assert code==200 and j["networks"][0]["ssid"]=="HomeWiFi", (code,j)
assert j["networks"][0]["hasPass"] is True and "wifi oid=" in j["diag"], j
code,j = api("/api/wifi",{"index":0,"ssid":"AbdoWiFi","pass":""})  # no confirm
assert code == 400, (code,j)
code,j = api("/api/wifi",{"index":0,"ssid":"AbdoWiFi","pass":"","confirm":True})
assert code==200, j
assert STATE["wifi"]["SSID"]=="AbdoWiFi"
assert "KeyPassphrase" not in STATE["wifi"].get("Security",{}), STATE["wifi"]  # masked not resent
code,j = api("/api/wifi",{"index":0,"ssid":"AbdoWiFi","pass":"short","confirm":True})
assert code == 502, (code,j)  # <8 chars rejected honestly
code,j = api("/api/reboot",{}); assert code == 400, (code,j)  # confirm required
code,j = api("/api/reboot",{"confirm":True}); assert code==200 and STATE["reboots"]==1, (code,j,STATE)
code,j = api("/api/logout",{}); assert code==200,j
assert STATE["logouts"] >= 1, STATE  # only Abdo's logout button ends it
# saved login: persists after logout, auto-login works, forget clears it
assert json.load(open(S.LOGIN_FILE))["user"] == "admin"
code,j = api("/api/saved-login"); assert code==200 and j["user"]=="admin" and "pass" not in j, j
cookie = ""
code,j = api("/api/saved-login",{}); assert code==200, j  # auto-login from saved
code,j = api("/api/logout",{}); assert code==200 and os.path.exists(S.LOGIN_FILE)
code,j = api("/api/forget-login",{}); assert code==200 and not os.path.exists(S.LOGIN_FILE)
code,j = api("/api/saved-login",{}); assert code==404, (code,j)
# ledger delta unit: reset handling
led = S.Ledger(os.path.join(tmp,"l2.json"))
led.accumulate("M",100,200); led.accumulate("M",150,260)
assert led.totals("M")["all"] == 110
led.accumulate("M",10,20)  # counter reset
assert led.totals("M")["all"] == 140
# password never in ledger (only in router-login.json, Abdo's choice)
assert "secret123" not in open(os.path.join(tmp,"ledger.json")).read()
# --- Ponytail must-fix 1-8 regression tests ---
# 8: exact counters win, totals never charged to a device; direction vanish re-baselines
assert S._counter_pair({"BytesSent":10,"BytesReceived":20,"TotalBytesSent":999999,
                        "TotalBytesReceived":888888}) == (10,20)
assert S._counter_pair({"Stats":{"TxBytesTotal":999,"BytesSent":5,"BytesReceived":6}}) == (5,6)
led2 = S.Ledger(os.path.join(tmp,"l3.json"))
led2.accumulate("M",100,200); led2.accumulate("M",150,-1)   # recv vanishes
led2.accumulate("M",200,100000)                              # returns: no huge dump
assert led2.totals("M")["all"] == 50, led2.totals("M")  # sent delta only, no recv dump
led2.accumulate("M",250,100100); assert led2.totals("M")["all"] == 200
# 5: Enable as string "false" is NOT blocked
c5 = S.ZyxelClient("192.168.1.1")
c5.dal_get = lambda oid, **k: {"result":"ZCFG_SUCCESS","Object":[
    {"Name":"RouterBlock-X","MACAddress":"11:22:33:44:55:66","Index":0,"Enable":"false","Order":1},
    {"Name":"RouterBlock-Y","MACAddress":"AA:BB:CC:DD:EE:00","Index":1,"Enable":"true","Order":2}]}
rules = c5.block_rules(); assert rules[0]["enabled"] is False and rules[1]["enabled"] is True, rules
assert "حظر إنترنت IPv4" in open(S.__file__,encoding="utf-8").read()
# 4: login retries 3x only for busy session, never for unknown refusal
for kind, want in (("busy",3),("unknown",1)):
    c4 = S.ZyxelClient("192.168.1.1"); calls = [0]
    def fake_once(u,p,kind=kind,calls=calls):
        calls[0] += 1; e = S.RouterError(kind)
        if kind=="busy": e.busy = True
        raise e
    c4._login_once = fake_once; c4.logout = lambda force=False: None
    try: c4.login("admin","x"); assert False
    except S.RouterError: pass
    assert calls[0] == want, (kind,calls)
# 1: masked PPPoE password is never sent back
c1 = S.ZyxelClient("192.168.1.1"); sent = {}
c1.dal_write = lambda m,oid,idx,data: sent.update(data) or {"result":"ZCFG_SUCCESS"}
info = {"oid":"Device.PPP.Interface","index":1,"userKey":"Username","passKey":"Password",
        "encapKey":None,"vlanKey":None,"mtuKey":None,"vpiKey":None,"vciKey":None,"encap":"",
        "raw":{"Index":1,"Username":"old@isp","Password":"****","PPPPassword":"****"}}
c1.pppoe_interfaces = lambda: [{"oid":info["oid"],"index":1,"user":"new@isp"}]
c1.update_pppoe(info,"new@isp","",None,None,None,None)
assert "Password" not in sent and "PPPPassword" not in sent, sent
sent.clear(); c1.update_pppoe(info,"new@isp","****",None,None,None,None)
assert "Password" not in sent, sent
sent.clear(); c1.update_pppoe(info,"new@isp","realpw",None,None,None,None)
assert sent["Password"] == "realpw", sent
# 2: probe winners cached (no 17-OID sweep every refresh)
assert S._PROBE_CACHE, "probe cache empty"
# 7: QoS clone strips other device MAC/IP, wrong saved rate rolls back
c7 = S.ZyxelClient("192.168.1.1"); writes = []
q_t = {"Index":0,"Name":"Default","RateLimit":0,"Priority":1,"Interface":"LAN",
       "DestMACAddress":"11:22:33:44:55:66","SourceIP":"192.168.1.99"}
cl_t = {"Index":0,"Name":"DefaultC","DestMACAddress":"11:22:33:44:55:66",
        "SourceMACAddress":"11:22:33:44:55:66","DestIP":"192.168.1.99","QueueIndex":0}
state7 = {"queues":[dict(q_t)],"classes":[dict(cl_t)],"bad_rate":True}
def probe7():
    return {"queueOid":"qos_queue","classOid":"qos_classifier",
            "queues":state7["queues"],"classes":state7["classes"]}
def write7(method,oid,idx,data):
    writes.append((method,oid,idx,dict(data)))
    if method=="POST" and oid=="qos_queue":
        q=dict(data); q["Index"]=5
        if state7["bad_rate"]: q["RateLimit"]=999
        state7["queues"].append(q)
    if method=="POST" and oid=="qos_classifier":
        cl=dict(data); cl["Index"]=6; state7["classes"].append(cl)
    if method=="DELETE" and oid=="qos_queue":
        state7["queues"]=[q for q in state7["queues"] if q["Index"]!=idx]
    if method=="DELETE" and oid=="qos_classifier":
        state7["classes"]=[q for q in state7["classes"] if q["Index"]!=idx]
    return {"result":"ZCFG_SUCCESS"}
c7._probe_qos = probe7; c7.dal_write = write7
try:
    c7.set_limit("11:22:33:44:55:66","192.168.1.5",10,0); assert False
except S.RouterError: pass
qpost = [w[3] for w in writes if w[0]=="POST" and w[1]=="qos_queue"][0]
assert qpost["DestMACAddress"]=="" and qpost["SourceIP"]=="", qpost  # stripped
assert not any(q["Name"].startswith("RouterQ-") for q in state7["queues"]), state7  # rolled back
state7["bad_rate"]=False; writes.clear()
c7.set_limit("11:22:33:44:55:66","192.168.1.5",10,0)
cpost = [w[3] for w in writes if w[0]=="POST" and w[1]=="qos_classifier"][0]
assert cpost["DestMACAddress"]=="11:22:33:44:55:66" and cpost["SourceMACAddress"]=="", cpost
assert cpost["DestIP"] in ("","192.168.1.5"), cpost
# 3+6: background never logs in over the manual session; LAN warning present
src = open(S.__file__,encoding="utf-8").read()
if "def poll_loop" in src:
    seg = src.split("def poll_loop")[1].split("\nAPP =")[0]
    assert ".login(" not in seg and ".logout(" not in seg, seg
    assert "شبكة موثوقة" in src
print("PONYTAIL MUST-FIX TESTS PASSED")
print("ALL MOCK TESTS PASSED")

# --- Ponytail must-fix 1-5 (quota/wifi/reboot) ---
src=open(os.path.join(os.path.dirname(os.path.abspath(__file__)),"router-iphone.py"),encoding="utf-8").read()
assert "تقسيم الجيجات" not in src and "الاستهلاك" not in src and "QUOTA" not in src  # quota/usage removed
assert "لو النت ما قطعش خلال دقيقة يبقى الراوتر ما نفذش" in src  # 4 honest reboot
# 5 wifi: no router index -> refuse; minimal payload only
c=S.ZyxelClient("192.168.1.1"); sent={}
c.dal_write=lambda m,oid,idx,data: sent.update(m=m,oid=oid,idx=idx,data=data)
c.wifi_networks=lambda:[{"oid":"wlan","index":1,"ssid":"New"}]
info={"oid":"wlan","index":None,"raw":{"SSID":"Old","Extra":"x"},"ssidKey":"SSID","passKey":None}
try:
    c.update_wifi(info,"New",""); assert False, "index None must refuse"
except S.RouterError: pass
info["index"]=1; info["raw"]={"Index":1,"SSID":"Old","Extra":"x","Security":{"KeyPassphrase":"****"}}
c.update_wifi(info,"New","")
assert sent["data"]=={"Index":1,"SSID":"New"}, sent  # minimal, no masked pass, no extras
# 401 stale session: clear + retry once; second 401 stops with friendly Arabic
for fails, want_calls in ((1,2),(3,3)):
    c8=S.ZyxelClient("192.168.1.1"); calls=[0]; forced=[0]
    def once401(u,p,fails=fails,calls=calls):
        calls[0]+=1
        if calls[0]<=fails:
            e=S.RouterError("HTTP 401 من الراوتر"); e.code=401; raise e
    c8._login_once=once401
    c8.logout=lambda force=False: forced.__setitem__(0,forced[0]+bool(force))
    if fails==1:
        c8.login("admin","x"); assert calls[0]==2 and forced[0]==1,(calls,forced)
    else:
        try: c8.login("admin","x"); assert False
        except S.RouterError as e:
            assert "اقفل أي صفحة راوتر" in str(e) and "401" not in str(e), e
        assert calls[0]==3 and forced[0]==2,(calls,forced)  # 3 tries then stops
# RouterChef controls: max devices / hide / enable, verified payload
c9=S.ZyxelClient("192.168.1.1"); sent9={}
c9.dal_write=lambda m,oid,idx,data: sent9.update(data=data)
c9.wifi_networks=lambda:[{"oid":"wlan","index":1,"ssid":"New","security":"WPA2-Personal","maxDev":10,"hidden":True,"enabled":False}]
info9={"oid":"wlan","index":1,"raw":{"Index":1,"SSID":"Old","MaxAssociatedDevices":32,"wlHide":False,"wlEnable":True},"ssidKey":"SSID","passKey":None}
c9.update_wifi(info9,"New","",None,10,True,False)
assert sent9["data"]=={"Index":1,"SSID":"New","MaxAssociatedDevices":10,"wlHide":True,"wlEnable":False}, sent9
print("PONYTAIL 1-5 TESTS PASSED")

# login cooldown: auto-login blocked after 401 lock, no hammering
import time as _t
S._LOGIN_COOLDOWN["until"] = _t.time() + 300
_c = S.ZyxelClient("192.168.1.1")
try:
    _c.login("admin", "x", auto=True); assert False
except S.RouterError as e:
    assert "استنى" in str(e), e
S._LOGIN_COOLDOWN["until"] = 0.0
print("cooldown ok")
