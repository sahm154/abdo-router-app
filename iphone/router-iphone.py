#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Router iPhone (a-Shell) — stdlib only, single file. Serves Arabic RTL UI on 127.0.0.1 and proxies
to a Zyxel DAL router (same protocol as Router 4.0 Android).
Login is saved only on this iPhone in ~/Documents/router-login.json (Abdo's choice); never logged.
Ledger persists in ~/Documents. No threads/forks: usage polls on refresh
and every 60s while the page is open; iOS suspends a-Shell in background.
"""
import base64, copy, datetime, hashlib, http.cookiejar, json, os, re, secrets
import socket, ssl, subprocess, sys, threading, time, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
_DOCS = os.path.expanduser("~/Documents")
LEDGER_FILE = os.path.join(_DOCS if os.path.isdir(_DOCS) else HERE, "router-usage-ledger.json")
LOGIN_FILE = os.environ.get("ROUTER_LOGIN_FILE", os.path.join(
    _DOCS if os.path.isdir(_DOCS) else HERE, "router-login.json"))

def load_saved_login():
    try:
        d = json.load(open(LOGIN_FILE, encoding="utf-8"))
        if d.get("host") and d.get("user") and d.get("pass"): return d
    except Exception: pass
    return None
def save_saved_login(host, user, password):
    try:
        tmp = LOGIN_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"host": host, "user": user, "pass": password}, f)
        try: os.chmod(tmp, 0o600)
        except OSError: pass
        os.replace(tmp, LOGIN_FILE)
    except OSError: pass
def forget_saved_login():
    try: os.remove(LOGIN_FILE)
    except OSError: pass
PORT = int(os.environ.get("ROUTER_WEB_PORT", "8080"))

# ---------------- pure-python AES-256-CBC (stdlib has no AES) ----------------
def _gf_mul(a, b):
    r = 0
    while b:
        if b & 1: r ^= a
        a = ((a << 1) ^ 0x11B) & 0xFF if a & 0x80 else a << 1
        b >>= 1
    return r
def _gf_pow(a, e):
    r = 1
    while e:
        if e & 1: r = _gf_mul(r, a)
        a = _gf_mul(a, a); e >>= 1
    return r
_SBOX = []
for _i in range(256):
    _inv = 0 if _i == 0 else _gf_pow(_i, 254)
    _s = _inv
    for _k in (1, 2, 3, 4):
        _s ^= ((_inv << _k) | (_inv >> (8 - _k))) & 0xFF
    _SBOX.append((_s ^ 0x63) & 0xFF)
_INV_SBOX = [0] * 256
for _i, _v in enumerate(_SBOX): _INV_SBOX[_v] = _i
_RCON = [1, 2, 4, 8, 16, 32, 64]

def _expand_key(key):
    nk = len(key) // 4; nr = nk + 6
    w = [list(key[4*i:4*i+4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i-1])
        if i % nk == 0:
            t = [_SBOX[t[1]] ^ _RCON[i//nk - 1], _SBOX[t[2]], _SBOX[t[3]], _SBOX[t[0]]]
        elif nk > 6 and i % nk == 4:
            t = [_SBOX[x] for x in t]
        w.append([w[i-nk][j] ^ t[j] for j in range(4)])
    return w, nr

def _aes_block(block, w, nr, decrypt=False):
    s = [[block[4*c + r] for c in range(4)] for r in range(4)]
    def add_rk(rnd):
        for c in range(4):
            for r in range(4): s[r][c] ^= w[4*rnd + c][r]
    def sub(box):
        for r in range(4):
            for c in range(4): s[r][c] = box[s[r][c]]
    def shift(inv):
        for r in range(1, 4):
            s[r] = s[r][-r:] + s[r][:-r] if inv else s[r][r:] + s[r][:r]
    def mix(inv):
        for c in range(4):
            a = [s[r][c] for r in range(4)]
            if not inv:
                s[0][c] = _gf_mul(a[0],2) ^ _gf_mul(a[1],3) ^ a[2] ^ a[3]
                s[1][c] = a[0] ^ _gf_mul(a[1],2) ^ _gf_mul(a[2],3) ^ a[3]
                s[2][c] = a[0] ^ a[1] ^ _gf_mul(a[2],2) ^ _gf_mul(a[3],3)
                s[3][c] = _gf_mul(a[0],3) ^ a[1] ^ a[2] ^ _gf_mul(a[3],2)
            else:
                s[0][c] = _gf_mul(a[0],14) ^ _gf_mul(a[1],11) ^ _gf_mul(a[2],13) ^ _gf_mul(a[3],9)
                s[1][c] = _gf_mul(a[0],9) ^ _gf_mul(a[1],14) ^ _gf_mul(a[2],11) ^ _gf_mul(a[3],13)
                s[2][c] = _gf_mul(a[0],13) ^ _gf_mul(a[1],9) ^ _gf_mul(a[2],14) ^ _gf_mul(a[3],11)
                s[3][c] = _gf_mul(a[0],11) ^ _gf_mul(a[1],13) ^ _gf_mul(a[2],9) ^ _gf_mul(a[3],14)
    if not decrypt:
        add_rk(0)
        for rnd in range(1, nr):
            sub(_SBOX); shift(False); mix(False); add_rk(rnd)
        sub(_SBOX); shift(False); add_rk(nr)
    else:
        add_rk(nr)
        for rnd in range(nr - 1, 0, -1):
            sub(_INV_SBOX); shift(True); add_rk(rnd); mix(True)
        sub(_INV_SBOX); shift(True); add_rk(0)
    return bytes(s[r][c] for c in range(4) for r in range(4))

def aes_cbc_encrypt(key, iv, data):
    pad = 16 - len(data) % 16
    data = data + bytes([pad]) * pad
    w, nr = _expand_key(key); out = b""; prev = iv
    for i in range(0, len(data), 16):
        blk = bytes(a ^ b for a, b in zip(data[i:i+16], prev))
        prev = _aes_block(blk, w, nr); out += prev
    return out

def aes_cbc_decrypt(key, iv, data):
    w, nr = _expand_key(key); out = b""; prev = iv
    for i in range(0, len(data), 16):
        blk = data[i:i+16]
        out += bytes(a ^ b for a, b in zip(_aes_block(blk, w, nr, True), prev))
        prev = blk
    return out[:-out[-1]] if out and 0 < out[-1] <= 16 else out

# ---------------- RSA PKCS#1 v1.5 encrypt (parse SPKI / PKCS#1 DER) ----------------
def _der_read(buf, pos):
    tag = buf[pos]; pos += 1
    ln = buf[pos]; pos += 1
    if ln & 0x80:
        n = ln & 0x7F; ln = int.from_bytes(buf[pos:pos+n], "big"); pos += n
    return tag, buf[pos:pos+ln], pos + ln

def rsa_parse_pubkey(der):
    # SPKI: SEQ{ SEQ{oid}, BITSTRING{ SEQ{n,e} } } ; PKCS1: SEQ{n,e}
    tag, body, _ = _der_read(der, 0)
    t1, b1, p1 = _der_read(body, 0)
    if t1 == 0x30:  # SPKI
        t2, b2, _ = _der_read(body, p1)
        inner = b2[1:] if t2 == 0x03 else b2  # skip unused-bits byte
        _, seq, _ = _der_read(inner, 0)
        _, nb, p = _der_read(seq, 0); _, eb, _ = _der_read(seq, p)
    else:
        _, nb, p = _der_read(body, 0); _, eb, _ = _der_read(body, p)
    return int.from_bytes(nb, "big"), int.from_bytes(eb, "big")

def rsa_encrypt(n, e, msg):
    k = (n.bit_length() + 7) // 8
    ps = bytearray()
    while len(ps) < k - len(msg) - 3:
        b = secrets.token_bytes(1)
        if b != b"\x00": ps += b
    em = b"\x00\x02" + bytes(ps) + b"\x00" + msg
    return pow(int.from_bytes(em, "big"), e, n).to_bytes(k, "big")

# ---------------- Zyxel DAL client (port of router40/ZyxelClient.java) ----------------
SENT_FIELDS = ["X_ZYXEL_BytesSent","BytesSent","TxBytes","TXBytes","TransmitBytes",
    "BytesTransmitted","SentBytes","UploadBytes","X_ZYXEL_TxBytes","X_ZYXEL_TransmitBytes",
    "TxByte","BytesTx","OutBytes","OutputBytes"]
RECV_FIELDS = ["X_ZYXEL_BytesReceived","BytesReceived","RxBytes","RXBytes","ReceiveBytes",
    "BytesReceivedTotal","ReceivedBytes","DownloadBytes","X_ZYXEL_RxBytes",
    "X_ZYXEL_ReceiveBytes","RxByte","BytesRx","InBytes","InputBytes"]
MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")

class RouterError(Exception): pass

def _long_field(h, names):
    for n in names:
        if n in h:
            try: return int(float(str(h[n]).replace(",", "").strip()))
            except Exception: pass
    return -1

def _bool_field(h, names):
    for n in names:
        if n in h:
            v = h[n]
            if isinstance(v, bool): return v
            t = str(v).strip().lower()
            if t in ("true","1","yes","active","connected","online","up"): return True
            if t in ("false","0","no","inactive","disconnected","offline","down"): return False
    return None

def _collect(v, out, depth=0):
    if depth > 6 or v is None: return
    if isinstance(v, dict):
        out.append(v)
        for x in v.values(): _collect(x, out, depth + 1)
    elif isinstance(v, list):
        for x in v: _collect(x, out, depth + 1)

def _mac_of(h):
    for n in ("PhysAddress","MACAddress","MacAddress","MAC","Mac","X_ZYXEL_MACAddress",
              "AssociatedDeviceMACAddress","StationMAC","ClientMAC","SrcMACAddress","SourceMACAddress","SrcMac","X_ZYXEL_SrcMACAddress"):
        m = str(h.get(n, "")).strip()
        if MAC_RE.match(m): return m.replace("-", ":").upper()
    return ""

def _objects_of(res):
    o = res.get("Object")
    if not isinstance(o, list): return None
    if len(o) == 1 and isinstance(o[0], dict):
        for v in o[0].values():
            if isinstance(v, list) and v and isinstance(v[0], dict): return v
    return o

def _key_like(o, *needles):
    for k in o:
        lk = k.lower()
        if any(n in lk for n in needles): return k
    return None

def _counter_pair(h):
    """(sent, received) bytes: exact known fields first, else first plausible
    field. Never a total/aggregate (that would charge the whole network to
    one device), never the max across fields."""
    objs = []; _collect(h, objs)
    sent = recv = -1
    for o in objs:
        if sent < 0: sent = _long_field(o, SENT_FIELDS)
        if recv < 0: recv = _long_field(o, RECV_FIELDS)
    if sent >= 0 and recv >= 0: return sent, recv
    for o in objs:
        for k, v in o.items():
            lk = re.sub(r"[^a-z]", "", k.lower())
            if "packet" in lk or "byte" not in lk: continue
            if any(x in lk for x in ("total","aggregate","sum","allbytes")): continue
            try: val = int(float(str(v).replace(",", "").strip()))
            except Exception: continue
            if sent < 0 and any(x in lk for x in ("sent","transmit","tx","upload","outgoing")):
                sent = val
            elif recv < 0 and any(x in lk for x in ("received","receive","rx","download","incoming")):
                recv = val
    return sent, recv

def _key_paths(v, prefix="", out=None, depth=0):
    """Nested key paths, names only (diagnostic; never values)."""
    if out is None: out=set()
    if depth>6: return out
    if isinstance(v,dict):
        for k,x in v.items():
            p=f"{prefix}.{k}" if prefix else str(k); out.add(p); _key_paths(x,p,out,depth+1)
    elif isinstance(v,list):
        for x in v: _key_paths(x,prefix+"[]",out,depth+1)
    return out

def _name_of(h):
    return " ".join(str(h.get(k, "")) for k in
        ("Name","Alias","Interface","X_ZYXEL_InterfaceName","X_ZYXEL_IfName",
         "X_ZYXEL_SrvName","LowerLayers","X_ZYXEL_Type","Type","X_ZYXEL_Ifname","IfName")).lower()

_PROBE_CACHE = {}  # host -> {"dev": oid|None, "wan": oid|None}; probe once per run
_LOGIN_COOLDOWN = {"until": 0.0}  # auto-login backoff: repeated failures lock the router account
LAST_LOGIN_STEPS = []  # step names only, for diagnostic (never values/passwords)

class ZyxelClient:
    def __init__(self, host, https=False):
        h = host.strip()
        for p in ("http://", "https://"):
            if h.startswith(p): h = h[len(p):]
        self.base = ("https://" if https else "http://") + h.rstrip("/")
        self.cookies = http.cookiejar.CookieJar()
        ctx = ssl._create_unverified_context()  # router self-signed cert on LAN
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookies),
            urllib.request.HTTPSHandler(context=ctx))
        self.aes_key = None; self.session_key = None
        self.user = ""; self.password = ""  # RAM only, for auto re-login
        self.host_key = h
        self.wan_sent = -1; self.wan_received = -1; self.diag = ""; self.usage_note = ""
        self.pppoe_diag = ""; self.wifi_diag = ""; self._hosts = {}

    def send(self, path, method, body=None, timeout=8):
        req = urllib.request.Request(self.base + path, method=method,
            data=body.encode() if body else None,
            headers={"Accept": "application/json, text/plain, */*",
                     "Content-Type": "application/json",
                     "Referer": self.base + "/", "User-Agent": "Mozilla/5.0",
                     **({"CSRFToken": self.session_key} if self.session_key else {})})
        try:
            with self.opener.open(req, timeout=timeout) as r:
                return r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            err = RouterError(f"HTTP {e.code} من الراوتر"); err.code = e.code
            try: err.body = e.read().decode("utf-8", "replace")[:500]
            except Exception: err.body = ""
            raise err

    def _encrypt(self, plain):
        iv = secrets.token_bytes(32)
        ct = aes_cbc_encrypt(self.aes_key, iv[:16], json.dumps(plain).encode())
        return {"content": base64.b64encode(ct).decode(),
                "iv": base64.b64encode(iv).decode()}

    def _decrypt_maybe(self, text):
        o = json.loads(text)
        if "content" in o and "iv" in o and self.aes_key:
            iv = base64.b64decode(o["iv"]); ct = base64.b64decode(o["content"])
            o = json.loads(aes_cbc_decrypt(self.aes_key, iv[:16], ct).decode())
        if o.get("sessionkey"): self.session_key = o["sessionkey"]
        return o

    def login(self, user, password, auto=False):
        if auto and time.time() < _LOGIN_COOLDOWN["until"]:
            mins = max(1, int((_LOGIN_COOLDOWN["until"] - time.time()) // 60) + 1)
            raise RouterError(f"الراوتر موقف الدخول مؤقتًا بعد محاولات فاشلة. استنى حوالي {mins} دقيقة وما تحاولش تاني دلوقتي.")
        if self.session_key: self.logout()  # never stack sessions on the router
        for attempt in range(3):  # 3 tries, fresh keys each; stop on explicit lock/wrong-pass
            try:
                self._login_once(user.strip(), password.strip("\r\n"))
                self.user, self.password = user.strip(), password.strip("\r\n")
                _LOGIN_COOLDOWN["until"] = 0.0
                return
            except RouterError as e:
                body = (getattr(e, "body", "") or "").lower()
                locked = any(x in body for x in ("lock", "captcha", "too many", "try again later"))
                busy = getattr(e, "busy", False) or any(
                    x in body for x in ("already", "logged in", "another user", "session"))
                wrong = any(x in body for x in ("wrong password", "invalid password", "incorrect"))
                if (busy or getattr(e, "code", None) == 401) and not locked and not wrong and attempt < 2:
                    self.logout(force=True); time.sleep(2 + attempt * 3); continue
                if locked or getattr(e, "code", None) == 401:
                    _LOGIN_COOLDOWN["until"] = time.time() + 300  # 5 min: stop hammering
                    raise RouterError("الراوتر رفض الدخول: غالبًا قفل مؤقت بعد محاولات كتير أو جلسة قديمة معلقة. "
                                      "استنى 5 دقائق من غير ما تحاول، اقفل أي صفحة راوتر مفتوحة، وبعدين حاول مرة واحدة بس. "
                                      "لو لسه رافض، جرّب كلمة المرور في صفحة الراوتر نفسها للتأكد منها.")
                raise
    def relogin(self):
        if not self.user: raise RouterError("سجّل الدخول أولًا.")
        self.logout(); self.login(self.user, self.password, auto=True)

    def _login_once(self, user, password):
        LAST_LOGIN_STEPS.clear()
        self.cookies.clear(); self.session_key = None; self.aes_key = None
        try:
            key_resp = json.loads(self.send("/getRSAPublickKey", "GET"))
            LAST_LOGIN_STEPS.append("rsa-key:ok")
        except RouterError as e:
            LAST_LOGIN_STEPS.append(f"rsa-key:http-{getattr(e,'code','?')}")
            if getattr(e, "code", None) == 401: raise  # let login() clear session + retry once
            raise RouterError("تعذر بدء تسجيل الدخول مع الراوتر. تأكد من العنوان والشبكة.")
        except Exception:
            raise RouterError("تعذر بدء تسجيل الدخول مع الراوتر. تأكد من العنوان والشبكة.")
        pem = re.sub(r"-----BEGIN (RSA )?PUBLIC KEY-----|-----END (RSA )?PUBLIC KEY-----|\s",
                     "", key_resp.get("RSAPublicKey", "").replace("\\/", "/"))
        if not pem: raise RouterError("لم يرسل الراوتر مفتاح الدخول. حاول مرة أخرى.")
        n, e = rsa_parse_pubkey(base64.b64decode(pem))
        self.aes_key = secrets.token_bytes(32)
        plain = {"Input_Account": user,
                 "Input_Passwd": base64.b64encode(password.encode()).decode(),
                 "currLang": "en", "RememberPassword": 0, "SHA512_password": False}
        payload = self._encrypt(plain)
        payload["key"] = base64.b64encode(rsa_encrypt(
            n, e, base64.b64encode(self.aes_key))).decode()
        try:
            raw = self.send("/UserLogin", "POST", json.dumps(payload))
            LAST_LOGIN_STEPS.append("userlogin:ok")
        except RouterError as e:
            LAST_LOGIN_STEPS.append(f"userlogin:http-{getattr(e,'code','?')}")
            raise
        try:
            res = self._decrypt_maybe(raw)
            if not isinstance(res, dict): raise ValueError("not an object")
        except Exception:
            low = raw.lower()
            if any(x in low for x in ("already","logged","session","busy","in use","another")):
                err = RouterError("الراوتر مشغول بجلسة دخول أخرى. جارٍ إغلاقها وإعادة المحاولة…")
            else:
                raise RouterError("وصل رد غير مفهوم من الراوتر أثناء تسجيل الدخول. حاول مرة أخرى.")
            err.busy = True; raise err
        result = str(res.get("result", ""))
        LAST_LOGIN_STEPS.append("userlogin-result:" + (result[:40] or "empty"))
        if "SUCCESS" in result.upper() or self.session_key:
            if not self.session_key:
                raise RouterError("قبل الراوتر الدخول لكنه لم يُنشئ جلسة. حاول مرة أخرى.")
            return
        u = result.upper()
        if any(x in u for x in ("ALREADY","BUSY","IN_USE","ANOTHER","MAX","SESSION","LOGGED")):
            err = RouterError("الراوتر مشغول بجلسة دخول أخرى. أغلق صفحة الراوتر أو انتظر قليلًا.")
            err.busy = True; raise err
        if any(x in u for x in ("LOCK","CAPTCHA","VERIFY","TOO_MANY","LIMIT","BLOCK")):
            raise RouterError("أوقف الراوتر محاولات الدخول مؤقتًا. انتظر بضع دقائق.")
        if any(x in u for x in ("PASSWORD","PASSWD","ACCOUNT","CREDENTIAL","AUTH_FAIL","LOGIN_FAIL")):
            raise RouterError("اسم المستخدم أو كلمة المرور غير صحيحة.")
        raise RouterError("رفض الراوتر تسجيل الدخول لسبب غير واضح، وليس بالضرورة كلمة المرور.")

    def logout(self, force=False):
        if self.session_key or force:
            for path in (f"/cgi-bin/UserLogout?sessionkey={self.session_key or ''}",
                         "/UserLogout"):
                try: self.send(path, "POST"); break
                except Exception: pass
        self.session_key = None; self.aes_key = None; self.cookies.clear()

    _STALE = ("SESSION","LOGIN","AUTH","TIMEOUT","EXPIRE","NOT_LOGIN","NO_LOGIN")
    def _stale(self, res):
        return isinstance(res, dict) and res.get("result") != "ZCFG_SUCCESS" and \
            any(x in str(res.get("result","")).upper() for x in self._STALE)
    def dal_get(self, oid, timeout=8, retry=True):
        if not self.session_key: self.relogin()
        try:
            res = self._decrypt_maybe(self.send(
                f"/cgi-bin/DAL?oid={oid}&sessionkey={self.session_key}", "GET", timeout=timeout))
        except Exception:
            if not retry: raise
            self.relogin()  # stale session after iOS suspend: fresh keys, retry once
            res = self._decrypt_maybe(self.send(
                f"/cgi-bin/DAL?oid={oid}&sessionkey={self.session_key}", "GET", timeout=timeout))
            return res
        if self._stale(res) and retry:
            self.relogin()
            res = self._decrypt_maybe(self.send(
                f"/cgi-bin/DAL?oid={oid}&sessionkey={self.session_key}", "GET", timeout=timeout))
        return res

    def dal_write(self, method, oid, index, data):
        if not self.session_key: self.relogin()
        def once():
            path = f"/cgi-bin/DAL?oid={oid}&sessionkey={self.session_key}"
            if index is not None: path += f"&Index={index}"
            return self._decrypt_maybe(self.send(path, method, json.dumps(self._encrypt(data))))
        try: res = once()
        except Exception:
            if method == "POST": raise  # avoid duplicating a create
            self.relogin(); res = once()
        if self._stale(res) and method != "POST":
            self.relogin(); res = once()
        if res.get("result") != "ZCFG_SUCCESS":
            r = str(res.get("result", "unknown"))
            if "INVALID_PARAM" in r:
                raise RouterError("الراوتر رفض القيمة المرسلة. حدّث القائمة وحاول مرة كمان، ولو استمرت انسخ التشخيص من الإعدادات وابعهته.")
            raise RouterError("الراوتر رفض العملية. حدّث وحاول مرة كمان.")
        return res

    def devices(self):
        diag = []
        res = self.dal_get("lanhosts")
        all_objs = []; _collect(res, all_objs)
        diag.append(f"oid=lanhosts result={res.get('result','?')} "
                    f"paths={sorted(_key_paths(res))}")
        by_mac = {}
        for h in all_objs:
            mac = _mac_of(h)
            if not mac: continue
            d = by_mac.setdefault(mac, {"name":"","ip":"","mac":mac,"type":"","ssid":"",
                                        "active":False,"sent":-1,"received":-1,
                                        "rssi":None,"signal":None,"phyrate":None})
            d["ip"] = d["ip"] or str(h.get("IPAddress", h.get("IP", "")))
            d["name"] = d["name"] or str(h.get("DeviceName", h.get("HostName", h.get("Name",""))))
            d["type"] = d["type"] or str(h.get("X_ZYXEL_ConnectionType",
                                         h.get("ConnectionType", h.get("InterfaceType",""))))
            d["ssid"] = d["ssid"] or str(h.get("WiFiname", h.get("SSID","")))
            act = _bool_field(h, ["Active","X_ZYXEL_Active","IsActive","Connected",
                                  "Online","Status","ConnectionStatus"])
            d["active"] = act if act is not None else bool(d["ip"])
            for src, dst in (("X_ZYXEL_RSSI","rssi"),("X_ZYXEL_SignalStrength","signal"),
                             ("X_ZYXEL_PhyRate","phyrate")):
                try:
                    v = float(h[src])
                    if v: d[dst] = v
                except Exception: pass
            bf = _bool_field(h, ["Internet_Blocking_Enable"])
            if bf is not None: d["net_blocked"] = bf
            if "Internet_Blocking_Enable" in h:
                self._hosts[mac] = h
            s, r = _counter_pair(h)
            if s >= 0: d["sent"] = s
            if r >= 0: d["received"] = r
        cache = _PROBE_CACHE.setdefault(self.host_key, {})
        if any(d["sent"] < 0 and d["received"] < 0 for d in by_mac.values()):
            dev_oids = ("qos_classification","qos_queue","qos","Device.QoS.Classification","Device.QoS.Queue","traffic_status","wlan_table","nat_session","LanHostInfo","Device.Hosts.Host","wlan_station_status",
                        "Device.WiFi.AccessPoint.AssociatedDevice","WLanInfo",
                        "Device.WiFi.AccessPoint","dhcp_client",
                        "Device.DHCPv4.Server.Pool.Client","EthInfo","wlan_station",
                        "station_status","wifi_station_status","nat_status","cardpage_status")
            if "dev" in cache: dev_oids = (cache["dev"],) if cache["dev"] else ()
            for oid in dev_oids:
                try:
                    _res = self.dal_get(oid, timeout=2, retry=False); objs = []; _collect(_res, objs)
                    diag.append(f"oid={oid} paths={sorted(_key_paths(_res))}")
                    for h in objs:
                        mac = _mac_of(h)
                        d = by_mac.get(mac) if mac else None
                        if not d:  # QoS classifier may carry only the device IP
                            ip = str(h.get("SrcIPAddress", h.get("SourceIPAddress", h.get("IPAddress",""))))
                            d = next((x for x in by_mac.values() if ip and x["ip"]==ip), None)
                            if d: mac = d["mac"]
                        if not mac: continue
                        if not d and oid.endswith("AssociatedDevice"):
                            d = by_mac.setdefault(mac, {"name":"","ip":"","mac":mac,
                                "type":"WiFi","ssid":"","active":True,"sent":-1,"received":-1})
                        if d:
                            s, r = _counter_pair(h)
                            if s >= 0: d["sent"] = s
                            if r >= 0: d["received"] = r
                except Exception as ex:
                    diag.append(f"oid={oid} error={type(ex).__name__}")
                if any(d["sent"] >= 0 or d["received"] >= 0 for d in by_mac.values()):
                    cache["dev"] = oid; break
            else:
                if "dev" not in cache: cache["dev"] = None  # probed: none work, stop asking
        self.wan_sent = self.wan_received = -1
        fallback = (-1, -1)
        wan_oids = ("cardpage_status","traffic_status","wan_traffic","lan_traffic",
                    "nat_status","eth_info","wlan_info","lan_info","wan_info",
                    "interface_stats","traffic","InterfaceStats","WANInfo",
                    "Device.PPP.Interface","Device.IP.Interface","EthInfo",
                    "Device.Ethernet.Interface","WLanInfo")
        if "wan" in cache: wan_oids = (cache["wan"],) if cache["wan"] else ()
        for oid in wan_oids:
            try:
                _res = self.dal_get(oid, timeout=2, retry=False); objs = []; _collect(_res, objs)
                diag.append(f"oid={oid} paths={sorted(_key_paths(_res))}")
                for h in objs:
                    s, r = _counter_pair(h)
                    if s < 0 and r < 0: continue
                    nm = _name_of(h)
                    if any(x in nm for x in ("wan","ppp","dsl","br_wan","internet","ptm","atm","pppoe")):
                        self.wan_sent, self.wan_received = s, r; break
                    if fallback[0] < 0 and not any(x in nm for x in ("lan","wlan","wifi","br0")):
                        fallback = (s, r)
                if self.wan_sent >= 0 or self.wan_received >= 0:
                    cache["wan"] = oid; break
                if fallback[0] >= 0 and "wan" not in cache: cache["wan"] = oid
            except Exception as ex:
                diag.append(f"oid={oid} error={type(ex).__name__}")
        else:
            if "wan" not in cache: cache["wan"] = None
        if self.wan_sent < 0 and self.wan_received < 0:
            self.wan_sent, self.wan_received = fallback
        self.usage_note = "" if (self.wan_sent>=0 or self.wan_received>=0) else \
            "الراوتر لا يرسل عدّادات استهلاك في هذا الفيرموير."
        if self.pppoe_diag: diag.append(self.pppoe_diag)
        if self.wifi_diag: diag.append(self.wifi_diag)
        self.diag = "\n".join(["login-steps=" + ",".join(LAST_LOGIN_STEPS)] + diag)
        for d in by_mac.values():
            if not d["name"]: d["name"] = "جهاز غير معروف"
        return list(by_mac.values())

    def status(self):
        objs = _objects_of(self.dal_get("status")) or []
        return objs[0] if objs else {}

    def block_rules(self):
        out = []
        try:
            for r in _objects_of(self.dal_get("firewall_acl")) or []:
                out.append({"name": str(r.get("Name","")),
                            "mac": str(r.get("MACAddress","")).upper(),
                            "index": int(r.get("Index", -1)),
                            "enabled": bool(_bool_field(r, ["Enable","Enabled","Active"])),
                            "order": int(r.get("Order", 0)),
                            "target": str(r.get("Target",""))})
        except Exception:
            pass
        return out

    def _host_blocked(self, mac):
        objs = []; _collect(self.dal_get("lanhosts"), objs)
        for h in objs:
            if _mac_of(h) == mac.upper() and "Internet_Blocking_Enable" in h:
                self._hosts[mac.upper()] = h
                return bool(_bool_field(h, ["Internet_Blocking_Enable"]))
        return None

    def set_block(self, mac, blocked):
        """Real VMG3625: lanhosts carries Internet_Blocking_Enable per host
        (the GUI 'Internet Blocking' toggle). Firewall-rule creation is
        rejected with ZCFG_INVALID_PARAM_VALUE on this firmware, so use
        the host toggle first, verify by re-read, firewall only as fallback."""
        mac = mac.upper()
        if self._host_blocked(mac) is blocked:
            if not blocked: self._delete_block_rules(mac)
            return
        host = self._hosts.get(mac, {})
        attempts = []
        if host:
            full = {k: v for k, v in host.items()
                    if not isinstance(v, (dict, list))}
            full["Internet_Blocking_Enable"] = blocked
            attempts.append(full)
        attempts.append({"PhysAddress": mac,
                         "Internet_Blocking_Enable": blocked})
        last = None
        for payload in attempts:
            try:
                self.dal_write("PUT", "lanhosts", None, payload)
            except Exception as e:
                last = e; continue
            if self._host_blocked(mac) is blocked:
                if not blocked: self._delete_block_rules(mac)
                return
            last = RouterError("لم يتغير الحظر على الراوتر.")
        if blocked:
            try:
                self._firewall_block(mac); return
            except Exception:
                pass
        raise last or RouterError("تعذر تنفيذ الحظر على هذا الراوتر. انسخ التشخيص من الإعدادات وابعهته.")

    def _firewall_block(self, mac):
        rules = self.block_rules()
        for r in rules:
            if r["enabled"] and r["mac"] == mac and \
               r["name"].startswith(("RouterBlock-", "AbdoBlock-")): return
        self.dal_write("POST", "firewall_acl", None, {
            "Enable": True, "Name": "RouterBlock-" + mac.replace(":", ""),
            "Interface": "ALL", "Order": max([r["order"] for r in rules], default=0) + 1,
            "Target": "Drop", "IPVersion": "IPv4", "SourceIP": "", "SourceMask": "32",
            "MACAddress": mac, "DestIP": "", "DestMask": "32",
            "X_ZYXEL_ServiceIndex": 0, "Direction": "LAN_TO_WAN",
            "X_ZYXEL_ScheduleRule": "", "Protocol": "ALL", "SourcePort": -1,
            "SourcePortRangeMax": -1, "DestPort": -1, "DestPortRangeMax": -1,
            "IPv6header": "", "IPv6headertypes": ""})

    def _delete_block_rules(self, mac, index=None):
        for r in self.block_rules():
            if (index is not None and r["index"] == index) or \
               (r["mac"] == mac.upper() and r["name"].startswith(("RouterBlock-","AbdoBlock-"))):
                if r["index"] >= 0:
                    try: self.dal_write("DELETE", "firewall_acl", r["index"], {})
                    except Exception: pass

    def block(self, mac):
        self.set_block(mac, True)

    def unblock(self, mac, index=None):
        self._delete_block_rules(mac, index)
        # host toggle off too (device may be offline: then rules only)
        try: self.set_block(mac, False)
        except Exception:
            if index is None: raise

    # QoS discovery-driven, same as Android v4
    def _probe_qos(self):
        info = {"queueOid": None, "classOid": None, "queues": [], "classes": []}
        for oid in ("qos_queue","qos_classification","qos_classifier","qos_general",
                    "qos","qos_shaper","qos_policer","bandwidth_management"):
            try:
                res = self.dal_get(oid)
                if res.get("result") != "ZCFG_SUCCESS": continue
                objs = _objects_of(res)
                if not objs: continue
                first = objs[0]
                is_q = _key_like(first,"ratelimit","rate_limit","shapingrate") and \
                       _key_like(first,"priority","weight","queue")
                is_c = _key_like(first,"mac") and _key_like(first,"queue","class")
                if is_q and not info["queueOid"]:
                    info["queueOid"], info["queues"] = oid, objs
                elif is_c and not info["classOid"]:
                    info["classOid"], info["classes"] = oid, objs
            except Exception: pass
        return info

    def _delete_by_prefix(self, oid, objs, prefix):
        for o in reversed(objs or []):
            nk = _key_like(o, "name")
            if nk and str(o.get(nk,"")).startswith(prefix) and int(o.get("Index",-1)) >= 0:
                try: self.dal_write("DELETE", oid, int(o["Index"]), {})
                except Exception: pass

    @staticmethod
    def _clone(template, name):
        o = copy.deepcopy(template); o.pop("Index", None)
        nk = _key_like(o, "name")
        if nk: o[nk] = name
        ek = _key_like(o, "enable", "active")
        if ek: o[ek] = True
        return o

    def set_limit(self, mac, ip, down_mbps, up_mbps):
        info = self._probe_qos()
        if not info["queueOid"] or not info["classOid"]:
            raise RouterError("لا يدعم هذا الراوتر كتابة قواعد تحديد السرعة.")
        suffix = mac.replace(":", "")
        self._delete_by_prefix(info["classOid"], info["classes"], "RouterC-" + suffix)
        self._delete_by_prefix(info["queueOid"], info["queues"], "RouterQ-" + suffix)
        if down_mbps <= 0 and up_mbps <= 0: return
        q_t, c_t = info["queues"][0], info["classes"][0]
        rate_key = _key_like(q_t, "ratelimit", "rate_limit", "shapingrate")
        if not rate_key: raise RouterError("لا يتضمن إعداد السرعة حقلًا معروفًا للحد.")
        try:
         for tag, mbps, iface, direction in (("D",down_mbps,"LAN","dest"),
                                            ("U",up_mbps,"WAN","source")):
            if mbps <= 0: continue
            q_name = f"RouterQ-{suffix}-{tag}"
            q = self._clone(q_t, q_name); q[rate_key] = mbps * 1000
            for k in list(q):  # never carry another device's MAC/IP in the clone
                if any(x in k.lower() for x in ("mac","ipaddr","ip_addr","sourceip","destip")):
                    q[k] = ""
            ifk = _key_like(q, "interface")
            if ifk and q.get(ifk):
                q[ifk] = re.sub(r"(?i)LAN|WAN", iface, str(q[ifk]))
            pk = _key_like(q, "priority")
            if pk: q[pk] = 8
            self.dal_write("POST", info["queueOid"], None, q)
            created = None
            for o in self._probe_qos()["queues"]:
                nk = _key_like(o, "name")
                if nk and o.get(nk) == q_name: created = o
            if not created: raise RouterError("لم تُحفظ قاعدة السرعة على الراوتر.")
            try: saved_rate = int(float(str(created.get(rate_key, -1))))
            except Exception: saved_rate = -1
            if saved_rate != mbps * 1000:
                raise RouterError("حفظ الراوتر حد سرعة مختلفًا عن المطلوب. تم التراجع.")
            c = self._clone(c_t, f"RouterC-{suffix}-{tag}")
            mac_key = None
            for k in c:
                lk = k.lower()
                if "mac" in lk and direction in lk: mac_key = k; break
                if "mac" in lk and not mac_key: mac_key = k
            if not mac_key: raise RouterError("لا يتضمن المصنّف حقلًا معروفًا لعنوان MAC.")
            for k in list(c):  # strip cloned MAC/IP, then set only this device
                if k != mac_key and any(x in k.lower() for x in
                        ("mac","ipaddr","ip_addr","sourceip","destip","destinationip")):
                    c[k] = ""
            c[mac_key] = mac.upper()
            mk = _key_like(c, "macmask", "mac_mask")
            if mk: c[mk] = "FF:FF:FF:FF:FF:FF"
            ipk = _key_like(c, direction + "ip", direction + "_ip",
                            "destinationip" if direction == "dest" else "sourceip")
            if ipk and ip: c[ipk] = ip
            qk = _key_like(c, "toqueue", "queueindex", "queue_index", "queue")
            if qk:
                c[qk] = int(created.get("Index", 0)) if isinstance(c.get(qk), (int, float)) else q_name
            ok = _key_like(c, "order")
            if ok: c[ok] = 1
            self.dal_write("POST", info["classOid"], None, c)
        except Exception:
            try:  # rollback partial rules, never leave half a limit
                info2 = self._probe_qos()
                self._delete_by_prefix(info2["classOid"], info2["classes"], "RouterC-" + suffix)
                self._delete_by_prefix(info2["queueOid"], info2["queues"], "RouterQ-" + suffix)
            except Exception: pass
            raise
        verify = self._probe_qos()
        if not any((_key_like(o,"name") and str(o.get(_key_like(o,"name"),""))
                    .startswith("RouterC-" + suffix)) for o in verify["classes"]):
            raise RouterError("لم تظهر القاعدة بعد الحفظ. رفضها الراوتر.")

    # PPPoE discovery-driven, same as Android v4
    def pppoe_interfaces(self):
        out = []; diag = []
        for oid in ("wan","broadband","Device.PPP.Interface","wan_interface",
                    "Broadband","ethwan","dsl_wan","wan_config","internet","ppp",
                    "pppoe","wan_setting","Device.IP.Interface","cardpage_status"):
            try:
                res = self.dal_get(oid)
                objs = []; _collect(res, objs)
                diag.append(f"pppoe oid={oid} result={res.get('result','?')} "
                            f"paths={sorted(_key_paths(res))}")
                if res.get("result") != "ZCFG_SUCCESS": continue
                for i, o in enumerate(objs):
                    uk = next((k for k in ("pppUsername","PPPUsername","PPPUserName","Username","UserName",
                        "X_ZYXEL_PPPUsername","PPPoEUsername","AccountName") if k in o), None)
                    if not uk: continue
                    def key(*names): return next((k for k in names if k in o), None)
                    info = {"oid": oid, "index": int(o[next(k for k in ("Index","index","Iid") if k in o)]) if any(k in o for k in ("Index","index","Iid")) else None, "raw": o,
                        "name": str(o.get("Name", o.get("X_ZYXEL_InterfaceName", "WAN"))),
                        "user": str(o.get(uk, "")), "userKey": uk,
                        "passKey": key("pppPassword","PPPPassword","Password","PPPoEPassword","X_ZYXEL_PPPPassword"),
                        "encapKey": key("Encapsulation","X_ZYXEL_Encapsulation","ConnectionType"),
                        "vlanKey": key("VLANID","VlanId","VLAN","X_ZYXEL_VLANID","8021pVLANID"),
                        "mtuKey": key("MTU","MaxMTUSize","MaxMRUSize","X_ZYXEL_MTU"),
                        "vpiKey": key("VPI","X_ZYXEL_VPI"), "vciKey": key("VCI","X_ZYXEL_VCI")}
                    info["encap"] = str(o.get(info["encapKey"], "")) if info["encapKey"] else ""
                    for f, k in (("vlan","vlanKey"),("mtu","mtuKey"),("vpi","vpiKey"),("vci","vciKey")):
                        info[f] = int(o[info[k]]) if info[k] and str(o.get(info[k],"")).lstrip("-").isdigit() else -1
                    if "vpivci" in o:  # real VMG3625: combined "8/35"
                        m = re.match(r"\s*(\d+)\s*/\s*(\d+)", str(o["vpivci"]))
                        if m: info["vpi"], info["vci"] = int(m.group(1)), int(m.group(2))
                    if not any(x["oid"] == oid and x["user"] == info["user"] for x in out):
                        out.append(info)
                if out: break
            except Exception as ex:
                diag.append(f"pppoe oid={oid} error={type(ex).__name__}")
        self.pppoe_diag = "\n".join(diag)
        return out

    def update_pppoe(self, info, user, password, vlan, mtu, vpi, vci):
        if not info.get("raw") or not info.get("userKey"):
            raise RouterError("لم يتم التعرف على إعدادات PPPoE في هذا الراوتر.")
        o = copy.deepcopy(info["raw"]); o[info["userKey"]] = user
        # Never send a masked/empty password back: drop every password field
        # unless a real new one was typed (a sent "****" would kill the line).
        for k in list(o):
            if any(x in k.lower() for x in ("password","passwd","passphrase")):
                del o[k]
        if password and set(password) != {"*"}:
            if not info["passKey"]: raise RouterError("لا يوجد حقل معروف لكلمة مرور PPPoE.")
            o[info["passKey"]] = password
        if info["encapKey"] and "PPPOE" not in info["encap"].upper():
            o[info["encapKey"]] = "PPPoE"
        for val, k in ((vlan,"vlanKey"),(mtu,"mtuKey"),(vpi,"vpiKey"),(vci,"vciKey")):
            if val is not None and val >= 0 and info[k]: o[info[k]] = val
        if "vpivci" in o and vpi is not None and vci is not None and vpi >= 0 and vci >= 0:
            o["vpivci"] = f"{vpi}/{vci}"
        if vlan is not None and vlan >= 0 and "VLANEnable" in o: o["VLANEnable"] = True
        self.dal_write("PUT", info["oid"], info["index"], o)
        for chk in self.pppoe_interfaces():
            if chk["oid"] == info["oid"] and chk["index"] == info["index"]:
                if chk["user"] != user:
                    raise RouterError("لم تُحفظ الإعدادات كما أُدخلت. تحقق من صفحة الراوتر.")
                return
        raise RouterError("تعذر التحقق من الحفظ. تحقق من صفحة الراوتر.")

    # Wi-Fi + reboot, discovery-driven like PPPoE. Public DAL references
    # (zyxel-mcp, EX5601/VMG family): SSIDs via Device.WiFi.SSID / WLanInfo,
    # reboot via POST /cgi-bin/Reboot. Fields unconfirmed on VMG3625-T50B,
    # so: read first, write only recognized fields, diagnostic lists names.
    WIFI_OIDS = ("wlan","wifi","WLanInfo","Device.WiFi.SSID",
                 "Device.WiFi.AccessPoint","wlan_config","wireless","ssid")
    def wifi_networks(self):
        out = []; diag = []; seen = set()
        for oid in self.WIFI_OIDS + ("reboot","restart","device_info",
                                     "BasicInformation","SysInfo"):
            try:
                res = self.dal_get(oid, timeout=3, retry=False)
                diag.append(f"wifi oid={oid} result={res.get('result','?')} "
                            f"paths={sorted(_key_paths(res))}")
                if oid not in self.WIFI_OIDS or res.get("result") != "ZCFG_SUCCESS":
                    continue
                objs = []; _collect(res, objs)
                for i, o in enumerate(objs):
                    sk = next((k for k in ("SSID","Ssid","ssid","X_ZYXEL_SSID",
                        "WirelessNetworkName") if str(o.get(k,"")).strip()), None)
                    if not sk: continue
                    pk = next((k for k in ("psk_value","PskDisplay","KeyPassphrase","PreSharedKey","PSK",
                        "Psk","wifiPassword","WpaPsk","WPAPSK","Passphrase",
                        "Password","X_ZYXEL_KeyPassphrase") if k in o), None)
                    # TR-181: password may live in nested Security object
                    sec = o.get("Security") if isinstance(o.get("Security"), dict) else None
                    if not pk and sec:
                        pk = next((k for k in ("KeyPassphrase","PreSharedKey")
                                   if k in sec), None)
                    band = str(o.get("OperatingFrequencyBand", o.get("Band", o.get("band",""))))
                    key = (oid, str(o[sk]), band)
                    if key in seen: continue
                    seen.add(key)
                    out.append({"oid": oid,
                        "index": int(o.get("Index", o.get("index", o.get("Iid", i)))),
                        "raw": o, "ssid": str(o[sk]), "ssidKey": sk,
                        "passKey": pk, "passInSecurity": bool(pk and sec and pk in sec),
                        "band": band, "security": str(o.get("SecurityMode","")),
                        "maxDev": o.get("MaxAssociatedDevices")})
            except Exception as ex:
                diag.append(f"wifi oid={oid} error={type(ex).__name__}")
        self.wifi_diag = "\n".join(diag)
        return out

    def update_wifi(self, info, ssid, password, security=None):
        if not info.get("raw") or not info.get("ssidKey"):
            raise RouterError("لم يتم التعرف على إعدادات الواي فاي في هذا الراوتر. انسخ التشخيص من الإعدادات وابعهته.")
        ssid = (ssid or "").strip()
        if not ssid or len(ssid) > 32:
            raise RouterError("اسم الشبكة من 1 إلى 32 حرفًا.")
        if password and not (8 <= len(password) <= 63):
            raise RouterError("كلمة مرور الواي فاي من 8 إلى 63 حرفًا، أو اتركها فارغة للإبقاء على الحالية.")
        if info.get("index") is None:
            raise RouterError("رقم الشبكة غير مؤكد من الراوتر، فمش هنخمن. انسخ التشخيص من الإعدادات وابعهته.")
        # Minimal payload: index keys + SSID (+ new password only).
        o = {k: info["raw"][k] for k in ("Index","index","Iid") if k in info["raw"]}
        o[info["ssidKey"]] = ssid
        if password and set(password) != {"*"}:
            if not info["passKey"]:
                raise RouterError("لا يوجد حقل معروف لكلمة مرور الواي فاي في هذا الراوتر. انسخ التشخيص وابعهته.")
            if info.get("passInSecurity"): o["Security"] = {info["passKey"]: password}
            elif info["oid"] == "wlan": o["psk_value"] = password
            else: o[info["passKey"]] = password
        want_sec = None
        if security in ("wpa2", "wpa2wpa3"):
            cur = str(info["raw"].get("SecurityMode", ""))
            if not cur:
                raise RouterError("وضع الأمان غير معروف في هذا الراوتر، فمش هنخمن. غيّره من صفحة الراوتر.")
            # Keep the firmware's own naming style, change only the generation.
            if "PERSONAL" in cur.upper():
                want_sec = "WPA2-Personal" if security == "wpa2" else "WPA2-WPA3-Personal"
            elif "SAE" in cur.upper() or "PSK" in cur.upper():
                want_sec = "WPA2-PSK" if security == "wpa2" else "WPA2-PSK/WPA3-SAE"
            else:
                want_sec = "WPA2" if security == "wpa2" else "WPA2/WPA3"
            if want_sec.upper() != cur.upper():
                o["SecurityMode"] = want_sec
            else:
                want_sec = None
        self.dal_write("PUT", info["oid"], info["index"], o)
        for chk in self.wifi_networks():
            if chk["oid"] == info["oid"] and chk["index"] == info["index"]:
                if chk["ssid"] != ssid:
                    raise RouterError("لم يُحفظ اسم الشبكة كما أُدخل. تحقق من صفحة الراوتر.")
                if want_sec:
                    got = chk.get("security","").upper()
                    ok = "WPA2" in got and (security != "wpa2" or "WPA3" not in got)
                    if not ok:
                        raise RouterError("الراوتر ما طبّقش وضع الأمان المطلوب (لسه " +
                            (chk.get("security") or "غير معروف") + "). جرّب من صفحة الراوتر.")
                return
        raise RouterError("تعذر التحقق من الحفظ. تحقق من صفحة الراوتر.")

    def reboot(self):
        if not self.session_key: self.relogin()
        # zyxel-mcp (same DAL family): POST /cgi-bin/Reboot, session cookie.
        # Router drops the connection while restarting; that is success-ish,
        # an explicit HTTP error is failure. Never claim more than sent.
        try:
            self.send(f"/cgi-bin/Reboot?sessionkey={self.session_key}",
                      "POST", timeout=5)
        except RouterError:
            raise RouterError("رفض الراوتر أمر إعادة التشغيل. جرّب من صفحة الراوتر.")
        except Exception:
            pass  # connection dropped = restarting
        self.session_key = None; self.aes_key = None; self.cookies.clear()


# ---------------- usage ledger (delta accounting, JSON on host) ----------------
class _NoLock:
    def __enter__(self): return self
    def __exit__(self,*a): return False
class Ledger:
    def __init__(self, path=LEDGER_FILE):
        self.path = path; self.lock = _NoLock(); self.data = {}
        try:
            with open(path, encoding="utf-8") as f: self.data = json.load(f)
        except Exception: self.data = {}
    @staticmethod
    def _delta(last, cur):
        if cur < 0 or last is None or last < 0: return 0
        return cur - last if cur >= last else cur  # reset/wrap
    def accumulate(self, ident, sent, received):
        if sent < 0 and received < 0: return
        if sent < 0 or received < 0:
            # One direction vanished: re-baseline, add nothing. Otherwise its
            # return would dump the whole gap into one day as a huge delta.
            with self.lock:
                e = self.data.setdefault(ident, {})
                if sent >= 0: e["last_s"] = sent
                else: e.pop("last_s", None)
                if received >= 0: e["last_r"] = received
                else: e.pop("last_r", None)
                tmp = self.path + ".tmp"
                with open(tmp, "w", encoding="utf-8") as fh: json.dump(self.data, fh)
                os.replace(tmp, self.path)
            return
        now = datetime.datetime.now()
        day, mon = now.strftime("%Y-%m-%d"), now.strftime("%Y-%m")
        with self.lock:
            e = self.data.setdefault(ident, {})
            d_down = self._delta(e.get("last_r"), received)
            d_up = self._delta(e.get("last_s"), sent)
            if received >= 0: e["last_r"] = received
            if sent >= 0: e["last_s"] = sent
            for k in (f"day_{day}", f"mon_{mon}", "all"):
                e[k + "_r"] = e.get(k + "_r", 0) + d_down
                e[k + "_s"] = e.get(k + "_s", 0) + d_up
            e["updated"] = int(time.time())
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f: json.dump(self.data, f)
            os.replace(tmp, self.path)
    def totals(self, ident):
        now = datetime.datetime.now()
        with self.lock: e = dict(self.data.get(ident, {}))
        def s(k):
            if k + "_r" not in e and k + "_s" not in e: return -1
            return e.get(k + "_r", 0) + e.get(k + "_s", 0)
        return {"today": s("day_" + now.strftime("%Y-%m-%d")),
                "month": s("mon_" + now.strftime("%Y-%m")), "all": s("all")}
    def reset(self):
        with self.lock:
            self.data = {}
            try: os.remove(self.path)
            except OSError: pass

# ---------------- app state / sessions ----------------
class App:
    def __init__(self):
        self.ledger = Ledger()
        self.sessions = {}          # token -> {client, host, user, pass(RAM only)}
        self.lock = _NoLock()
    def new_session(self, client, host, user, password):
        token = secrets.token_urlsafe(32)
        with self.lock:
            self.sessions[token] = {"client": client, "host": host,
                                    "user": user, "pass": password,
                                    "last": time.time()}
        return token
    def record_usage(self, client, devices):
        for d in devices:
            self.ledger.accumulate(d["mac"], d["sent"], d["received"])
        self.ledger.accumulate("WAN", client.wan_sent, client.wan_received)
APP = App()

def lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("192.168.1.1", 80)); ip = s.getsockname()[0]; s.close(); return ip
    except Exception: return "127.0.0.1"
UI = r"""<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>Router</title><style>
/* Sahm design system: Telda true-black, mint accent, Cairo.
   Hallmark floor: tokens only, focus-visible, reduced-motion, overflow clip,
   transform/opacity transitions only. */
@import url('https://fonts.googleapis.com/css2?family=Cairo:wght@400;500;600;700;800&display=swap');
:root{--navy:#ffffff;--navy2:#161616;--ivory:#000000;--ivory2:#000000;--gold:#2fbf9b;--gold-dim:rgba(47,191,155,.12);--card:#101010;--line:rgba(255,255,255,.08);--line2:rgba(255,255,255,.15);--text:#ffffff;--muted:#a8a8a8;--faint:#a8a8a8;--red:#d64541;--red-dim:rgba(214,69,65,.10);--font:'Cairo',system-ui,-apple-system,sans-serif}
*{box-sizing:border-box}html,body{overflow-x:clip}
body{margin:0;color:var(--text);font-family:var(--font);font-size:15px;line-height:1.6;font-weight:400;-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility;background:#000000}
.wrap{max-width:560px;margin:auto;padding:34px 20px 132px}
h1{font-size:34px;font-weight:800;line-height:1.2;margin:10px 0 4px;color:var(--navy);overflow-wrap:break-word}
.sub{color:var(--muted);font-size:13px;font-weight:600;line-height:1.6;margin-bottom:22px}
.card{background:var(--card);border:1px solid var(--line);border-radius:20px;padding:24px 22px;margin:16px 0;box-shadow:0 10px 26px rgba(0,0,0,.35)}
/* staggered reveal + section transition: transform/opacity only */
@keyframes rise{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
.enter .card{animation:rise .5s cubic-bezier(.22,.8,.3,1) both}
.enter .card:nth-child(2){animation-delay:.06s}.enter .card:nth-child(3){animation-delay:.12s}
.enter .card:nth-child(4){animation-delay:.18s}.enter .card:nth-child(5){animation-delay:.24s}
.enter .card:nth-child(n+6){animation-delay:.3s}
.hero{display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;gap:8px;padding:28px 22px;flex-wrap:wrap;color:#ffffff;border:1px solid var(--line);background:#101010}
.hero .num{font-size:52px;font-weight:800;font-variant-numeric:tabular-nums;line-height:.95;min-width:56px;text-align:center;color:#2fbf9b}
.hero>div:nth-child(2){flex:none;min-width:128px}.hero .lbl{font-size:17px;white-space:nowrap;font-weight:800;line-height:1.45}
.hero .meta2{color:#a8a8a8;font-size:14px;line-height:1.8;margin-top:4px}
.badge{display:inline-block;background:var(--gold-dim);color:#2fbf9b;border-radius:999px;padding:0 10px;font-size:12px;font-weight:700;margin-inline-start:8px;vertical-align:2px}
button:focus-visible,input:focus-visible,summary:focus-visible{outline:2px solid var(--gold);outline-offset:3px}
label{display:block;color:var(--muted);font-size:13px;font-weight:700;margin:16px 0 7px}
input,select{font:inherit;font-weight:600;width:100%;background:#1a1a1a;border:1px solid var(--line);color:var(--text);border-radius:14px;padding:14px 16px;font-size:16px;min-height:52px;transition:border-color .18s ease}
input:focus{border-color:var(--gold);outline:none}
button{font:inherit;background:#2fbf9b;color:#04241b;border:1px solid #2fbf9b;border-radius:999px;padding:15px 20px;font-size:15px;font-weight:800;width:100%;min-height:54px;margin-top:18px;cursor:pointer;transition:transform .15s ease,opacity .15s ease}
button:hover{opacity:.92}button:active{transform:scale(.98)}
button.ghost{background:#161616;color:#ffffff;border:1px solid var(--line2)}
button.ghost:hover{border-color:var(--gold);opacity:1}
button.danger{background:var(--red-dim);color:var(--red);border-color:transparent}
button.small{width:auto;padding:9px 18px;font-size:14px;margin:0;min-height:44px}
.err{color:var(--red);min-height:22px;font-size:14px;line-height:1.7;margin-top:10px}.ok{color:#2fbf9b}
.dev{display:flex;justify-content:space-between;gap:12px;align-items:flex-start}
.name{font-weight:800;font-size:17px;line-height:1.45;color:var(--navy)}
.meta{color:var(--faint);font-size:13px;direction:ltr;text-align:right;font-variant-numeric:tabular-nums;margin-top:2px}
.devcard{text-align:left}.devcard .dev{direction:ltr}.devcard .meta{text-align:left}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:#3a3a3a;margin-left:7px;vertical-align:2px}
.dot.on{background:var(--gold);box-shadow:0 0 0 4px rgba(47,191,155,.16)}
.gb{font-size:15px;margin-top:8px;font-variant-numeric:tabular-nums}.gb b{color:#2fbf9b}
.row{display:flex;gap:10px;align-items:center;margin-top:16px}.row span{color:var(--muted);font-size:13px;font-weight:600;min-width:82px}
input[type=range]{flex:1;accent-color:var(--gold);padding:0;background:transparent;border:0;min-height:44px}
nav{position:fixed;bottom:calc(14px + env(safe-area-inset-bottom));left:14px;right:14px;max-width:532px;margin:auto;background:rgba(16,16,16,.94);backdrop-filter:blur(18px);-webkit-backdrop-filter:blur(18px);border:1px solid var(--line);border-radius:999px;display:flex;padding:6px;box-shadow:0 10px 26px rgba(0,0,0,.5);z-index:10}
nav .ind{position:absolute;bottom:6px;left:0;height:3px;width:44px;border-radius:99px;background:var(--gold);transition:transform .38s cubic-bezier(.22,.8,.3,1),opacity .2s ease;pointer-events:none}
nav button{flex:1;background:transparent;color:var(--faint);border:0;border-radius:999px;margin:0;padding:9px 2px 11px;font-size:12px;font-weight:700;line-height:1.35;min-height:52px;transition:color .2s ease,transform .15s ease}
nav button:hover{color:#ffffff}nav button.act{color:#2fbf9b;background:rgba(47,191,155,.12);font-weight:800}
nav svg{width:21px;height:21px;display:block;margin:0 auto 2px;stroke:currentColor;fill:none;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}
.hide{display:none}pre{white-space:pre-wrap;color:var(--muted);font-size:12px;direction:ltr;text-align:left}
.donutWrap{display:flex;align-items:center;gap:18px}.donut{position:relative;flex:none}
.donut .ctr{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center}
.donut .ctr b{font-size:20px;font-weight:800;font-variant-numeric:tabular-nums;line-height:1.2;color:var(--navy)}.donut .ctr span{color:var(--muted);font-size:12px;font-weight:600}
.qgrid{display:grid;grid-template-columns:1fr;gap:14px}.qgrid .card{margin:0}
.qin{display:flex;gap:8px;align-items:center;margin-top:12px}.qin input{padding:10px 12px;font-size:14px;border-radius:12px;min-height:46px}
.qin span{color:var(--muted);font-size:13px;white-space:nowrap}
.wnet{padding:4px 0 8px}.wmore{margin-top:16px;border-top:1px solid var(--line);padding-top:14px}
.wmore summary{color:var(--muted);font-weight:700;cursor:pointer;padding:10px 0;min-height:44px}
.wmore .wnet{border-top:1px solid var(--line);margin-top:12px;padding-top:12px}
.rviz{flex:none;width:110px;height:110px;margin:0 auto}
.rviz .body{fill:#161616;stroke:var(--line2)}
.rviz .ant{stroke:#ffffff;stroke-width:2.4;stroke-linecap:round}
.rviz .wave{fill:none;stroke:var(--gold);stroke-width:2.4;stroke-linecap:round;opacity:.25;animation:wave 2.6s ease-in-out infinite}
.rviz .wave.w2{animation-delay:.45s}.rviz .wave.w3{animation-delay:.9s}
@keyframes wave{0%,100%{opacity:.18}50%{opacity:.95}}
.rviz .led{fill:var(--gold);animation:led 2.6s ease-in-out infinite}
@keyframes led{0%,100%{opacity:.45}50%{opacity:1}}
.rviz .orbit{transform-origin:60px 62px;animation:orbit 16s linear infinite}
.rviz .orbit2{transform-origin:60px 62px;animation:orbit 26s linear infinite reverse}
@keyframes orbit{to{transform:rotate(360deg)}}
.rviz .sat{fill:var(--gold)}.rviz .sat2{fill:var(--navy2)}
.rviz .ring{fill:none;stroke:var(--line);stroke-dasharray:2 5}
.rviz.big{display:block;width:132px;height:132px;margin:6px auto 2px}#splash,#login{text-align:center}#login .card{text-align:start}
.hero .rviz .body{fill:rgba(248,246,241,.10);stroke:rgba(248,246,241,.4)}
.hero .rviz .ant{stroke:var(--ivory)}.hero .rviz .sat2{fill:var(--ivory)}
.hero .rviz .ring{stroke:rgba(248,246,241,.28)}
@media (prefers-reduced-motion:reduce){.enter .card,.rviz .wave,.rviz .led,.rviz .orbit,.rviz .orbit2{animation:none}button,nav button,nav .ind,input{transition:none}}
</style></head><body><div class="wrap">
<section id="splash"><svg class="rviz big" viewBox="0 0 120 120" aria-hidden="true"><circle class="ring" cx="60" cy="62" r="46"/><circle class="ring" cx="60" cy="62" r="34"/><g class="orbit"><circle class="sat" cx="60" cy="16" r="3.4"/></g><g class="orbit2"><circle class="sat2" cx="60" cy="28" r="2.8"/></g><path class="ant" d="M42 66 L30 38"/><path class="ant" d="M78 66 L90 38"/><circle class="sat" cx="30" cy="36" r="3"/><circle class="sat" cx="90" cy="36" r="3"/><path class="wave" d="M50 52a14 14 0 0 1 20 0"/><path class="wave w2" d="M44 45a23 23 0 0 1 32 0"/><path class="wave w3" d="M38 38a32 32 0 0 1 44 0"/><rect class="body" x="34" y="66" width="52" height="20" rx="9"/><circle class="led" cx="46" cy="76" r="3"/><circle class="led" cx="58" cy="76" r="3" style="animation-delay:.4s"/><circle class="led" cx="70" cy="76" r="3" style="animation-delay:.8s"/></svg><div class="sub">جارٍ الدخول…</div></section>
<section id="login" class="hide"><svg class="rviz big" viewBox="0 0 120 120" aria-hidden="true"><circle class="ring" cx="60" cy="62" r="46"/><circle class="ring" cx="60" cy="62" r="34"/><g class="orbit"><circle class="sat" cx="60" cy="16" r="3.4"/></g><g class="orbit2"><circle class="sat2" cx="60" cy="28" r="2.8"/></g><path class="ant" d="M42 66 L30 38"/><path class="ant" d="M78 66 L90 38"/><circle class="sat" cx="30" cy="36" r="3"/><circle class="sat" cx="90" cy="36" r="3"/><path class="wave" d="M50 52a14 14 0 0 1 20 0"/><path class="wave w2" d="M44 45a23 23 0 0 1 32 0"/><path class="wave w3" d="M38 38a32 32 0 0 1 44 0"/><rect class="body" x="34" y="66" width="52" height="20" rx="9"/><circle class="led" cx="46" cy="76" r="3"/><circle class="led" cx="58" cy="76" r="3" style="animation-delay:.4s"/><circle class="led" cx="70" cy="76" r="3" style="animation-delay:.8s"/></svg>
<div class="card"><label>عنوان الراوتر</label><input id="host" value="192.168.1.1" dir="ltr">
<label>اسم المستخدم</label><input id="user" autocomplete="username">
<label>كلمة المرور</label><input id="pass" type="password" autocomplete="current-password">
<div class="sub">بيانات الدخول بتتحفظ على الآيفون ده بس في ملفات a-Shell عشان تدخل لوحدها كل مرة.</div><div class="err" id="loginErr"></div><button onclick="login()">دخول</button><button class="ghost hide" id="forgetBtn" onclick="forgetLogin()">نسيان بيانات الدخول</button></div></section>

<section id="main" class="hide"><div class="dev"><h1 id="title">Router</h1>
<button class="small danger" onclick="logout()">خروج</button></div><div class="sub" id="status"></div>
<div id="tab-devices"></div>
<div id="tab-blocked" class="hide"></div>
<div id="tab-usage" class="hide"></div>
<div id="tab-settings" class="hide">
  <div class="card"><div class="name">تقسيم الجيجات — المتبقي من WE</div><div class="sub">المتبقي الرسمي بييجي من حسابك في WE، والراوتر مش بيعدّ كل جهاز. افتح حسابك، شوف المتبقي، واكتبه هنا زي ما هو.</div>
 <label>إجمالي الباقة (GB)</label><input id="qTotal" type="number" min="0" step="any" inputmode="decimal">
 <label>المتبقي الرسمي من WE (GB)</label><input id="qUsed" type="number" min="0" step="any" inputmode="decimal">
 <label>يوم التجديد الشهري (1-28، صفر = بدون تصفير تلقائي)</label><input id="qRenew" type="number" min="0" max="28" step="1" inputmode="numeric">
 <label style="display:flex;gap:8px;align-items:center"><input id="qAutoCut" type="checkbox" style="width:auto"> قطع عند إدخال استهلاك يخلّص الحصة (مش عدّ تلقائي)</label>
 <button class="ghost" onclick="window.open('https://my.te.eg','_blank')">افتح حسابي في WE لمعرفة المتبقي</button><button class="ghost" onclick="window.open('https://my.te.eg','_blank')">تجديد الباقة أو شحن سعة إضافية من WE</button><div class="sub">التجديد والدفع بيتموا في موقع WE الرسمي بس، التطبيق مش بيدفع ولا بيخزن كلمة مرور WE.</div><button onclick="saveQuota()">حفظ تقسيم الجيجات</button>
 <div class="sub" id="qMsg">المتبقي بيتقسم بالتساوي على المتصلين، وتقدر تخصص لكل جهاز من تبويب الاستهلاك.</div></div>
 <div class="card"><div class="name">الواي فاي والراوتر</div>
 <div id="wifiBox"><div class="sub">جارٍ قراءة شبكات الواي فاي…</div></div>
 <button class="danger" onclick="rebootRouter()">إعادة تشغيل الراوتر</button>
 <div class="sub">إعادة التشغيل بتقطع النت حوالي دقيقة والإعدادات بتفضل زي ما هي.</div>
 <div class="err" id="wifiMsg"></div></div>
 <div class="card"><div class="name">الإعدادات</div>
 <button class="ghost" onclick="copyDiag()">نسخ تشخيص الاستهلاك</button>
 <button class="ghost" onclick="resetLedger()">تصفير دفتر الاستهلاك</button>
 <button class="ghost" onclick="forgetLogin()">نسيان بيانات الدخول المحفوظة</button>
 <div class="sub">بيانات الدخول محفوظة على الآيفون ده بس في ملفات a-Shell. الخروج بيقفل الجلسة بس وبيسيبها محفوظة.</div>
 <button class="danger" onclick="logout()">تسجيل الخروج</button>
 <div class="err" id="setMsg"></div></div>
 <div class="card"><details class="wmore" style="margin:0;border:0;padding:0" ontoggle="if(this.open)loadPppoe()"><summary>تغيير اسم مستخدم وكلمة مرور PPPoE</summary><div id="tab-pppoe"></div></details></div></div>
</section></div>
<nav id="nav" class="hide" aria-label="أقسام التطبيق"><span class="ind" id="navInd" aria-hidden="true"></span>
<button data-t="devices" class="act" onclick="tab('devices')"><svg viewBox="0 0 24 24"><rect x="7" y="2" width="10" height="20" rx="2"/><path d="M11 18h2"/></svg>الأجهزة</button>
<button data-t="blocked" onclick="tab('blocked')"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M5.5 5.5l13 13"/></svg>المحظورين</button>
<button data-t="usage" onclick="tab('usage')"><svg viewBox="0 0 24 24"><path d="M4 20V10M10 20V4M16 20v-8M22 20H2"/></svg>الاستهلاك</button>
<button data-t="settings" onclick="tab('settings')"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M4.5 4.5l2 2M17.5 17.5l2 2M19.5 4.5l-2 2M6.5 17.5l-2 2"/></svg>الإعدادات</button></nav>
<script>
let DEV=[],BLOCKED=[],LINE={},DIAG='',PP=null;
let NAMES={},KNOWN=null;try{NAMES=JSON.parse(localStorage.getItem('router-names')||'{}');const k=localStorage.getItem('router-known');KNOWN=k?new Set(JSON.parse(k)):null}catch(e){}
const $=id=>document.getElementById(id);
async function api(path,body){let tok='';try{tok=localStorage.getItem('router-token')||''}catch(e){}
 const r=await fetch(path,{method:body?'POST':'GET',
 headers:{'Content-Type':'application/json','X-Session':tok},body:body?JSON.stringify(body):undefined});
 const j=await r.json().catch(()=>({}));if(j.token)try{localStorage.setItem('router-token',j.token)}catch(e){}
 if(!r.ok)throw new Error(j.error||'حدث خطأ');return j}
function showLogin(msg){$('splash').classList.add('hide');$('login').classList.remove('hide');
 if(msg)$('loginErr').textContent=msg}
function gb(b){if(b<0)return'—';if(b<1048576)return(b/1024).toFixed(0)+' KB';
 if(b<1073741824)return(b/1048576).toFixed(1)+' MB';return(b/1073741824).toFixed(2)+' GB'}
async function login(){$('loginErr').textContent='جارٍ الدخول…';
 try{const j=await api('/api/login',{host:$('host').value,user:$('user').value,pass:$('pass').value});
 $('pass').value='';$('splash').classList.add('hide');$('login').classList.add('hide');$('main').classList.remove('hide');
 $('nav').classList.remove('hide');$('title').textContent=j.model||'Router';refresh()}
 catch(e){$('loginErr').textContent=e.message}}
async function refresh(){try{const j=await api('/api/devices');DEV=j.devices;DIAG=j.diag||'';
 $('status').textContent=DEV.filter(d=>d.active).length+' جهاز متصل الآن';BLOCKED=j.blocked||[];LINE=j.line||{};renderDevices();renderBlocked();renderUsage(j.wan);fillQuotaInputs();checkAutoCut(j.wan);
 try{localStorage.setItem('router-known',JSON.stringify(DEV.map(d=>d.mac)));if(!KNOWN)KNOWN=new Set(DEV.map(d=>d.mac))}catch(e){}}
 catch(e){$('status').textContent=e.message}}
let LIM={},ST={};try{LIM=JSON.parse(localStorage.getItem('router-limits')||'{}')}catch(e){}
function saveLim(){try{localStorage.setItem('router-limits',JSON.stringify(LIM))}catch(e){}}
function limState(d){if(!ST[d.mac]){const a=LIM[d.mac]||{down:0,up:0};
 ST[d.mac]={down:a.down,up:a.up,ad:a.down,au:a.up,dirty:false,msg:''}}return ST[d.mac]}
function limLabel(v){return v>0?v+' Mbps':'بدون حد'}
function sigText(d){let s='';
 if(d.rssi){const q=d.rssi>=-50?'ممتازة':d.rssi>=-60?'قوية':d.rssi>=-70?'متوسطة':'ضعيفة';
  s+=' · إشارة '+q+' ('+Math.round(d.rssi)+' dBm)'}
 else if(d.signal)s+=' · إشارة '+Math.round(d.signal)+'%';
 if(d.phyrate)s+=' · سرعة الوصلة '+rate(d.phyrate);
 return s}
function rate(v){const n=+v;if(!isFinite(n)||n<=0)return'';return '<bdi dir="ltr">'+(n>=1000?(n/1000).toFixed(1):n)+' Mbps</bdi>'}
function renderDevices(){const on=DEV.filter(d=>d.active).length;
 const lineBits=[LINE.ssid?'شبكة '+esc(LINE.ssid):'',rate(LINE.down)?'تنزيل الخط '+rate(LINE.down):'',rate(LINE.up)?'رفع الخط '+rate(LINE.up):''].filter(Boolean).join(' · ');
 const hero=`<div class="card hero"><div class="num">${on}</div><div><div class="lbl">جهاز متصل الآن</div>
 <div class="meta2">${BLOCKED.length} محظور${lineBits?' · '+lineBits:''}</div>${QUOTA.total?`<div class="gb" style="font-size:20px">لسه <b>${fmtGB(Math.max(0,QUOTA.total-QUOTA.manualUsed))}</b> من ${fmtGB(QUOTA.total)} <span class="badge">من WE</span></div>`:''}</div><svg class="rviz" viewBox="0 0 120 120" aria-hidden="true"><circle class="ring" cx="60" cy="62" r="46"/><circle class="ring" cx="60" cy="62" r="34"/><g class="orbit"><circle class="sat" cx="60" cy="16" r="3.4"/></g><g class="orbit2"><circle class="sat2" cx="60" cy="28" r="2.8"/></g><path class="ant" d="M42 66 L30 38"/><path class="ant" d="M78 66 L90 38"/><circle class="sat" cx="30" cy="36" r="3"/><circle class="sat" cx="90" cy="36" r="3"/><path class="wave" d="M50 52a14 14 0 0 1 20 0"/><path class="wave w2" d="M44 45a23 23 0 0 1 32 0"/><path class="wave w3" d="M38 38a32 32 0 0 1 44 0"/><rect class="body" x="34" y="66" width="52" height="20" rx="9"/><circle class="led" cx="46" cy="76" r="3"/><circle class="led" cx="58" cy="76" r="3" style="animation-delay:.4s"/><circle class="led" cx="70" cy="76" r="3" style="animation-delay:.8s"/></svg></div>`;
 $('tab-devices').innerHTML=hero+DEV.map((d,i)=>{const s=limState(d);
 return `<div class="card devcard">
 <div class="dev"><div><div class="name"><span class="dot ${d.active?'on':''}"></span>${esc(NAMES[d.mac]||d.name)}${KNOWN&&!KNOWN.has(d.mac)?'<span class="badge">جديد</span>':''}</div>
 <div class="meta">${esc(d.ip)} · ${esc(d.mac)}${sigText(d)}</div></div>
 <div style="display:flex;flex-direction:row;gap:8px"><button class="small ${d.blocked?'ghost':'danger'}" title="حظر إنترنت IPv4" onclick="block(${i})">${d.blocked?'فك الحظر':'حظر'}</button>
 <button class="small ghost" onclick="renameDev(${i})">تسمية</button></div></div>
 <div class="gb">الحد الحالي: تنزيل <b>${limLabel(s.ad)}</b> · رفع <b>${limLabel(s.au)}</b></div>
 <div class="row"><span>تنزيل <b id="dv${i}">${limLabel(s.down)}</b></span><input type="range" min="0" max="30" value="${s.down}" id="down${i}" oninput="slide(${i},'down',this.value)"></div>
 <div class="row"><span>رفع <b id="uv${i}">${limLabel(s.up)}</b></span><input type="range" min="0" max="30" value="${s.up}" id="up${i}" oninput="slide(${i},'up',this.value)"></div>
 <button class="ghost" id="apply${i}" onclick="limit(${i})">${s.dirty?`تطبيق: تنزيل ${limLabel(s.down)} / رفع ${limLabel(s.up)}`:'تطبيق حد السرعة'}</button>
 <button class="ghost" id="reset${i}" onclick="resetLimit(${i})">إرجاع بدون حد</button>
 <div class="sub" id="limMsg${i}">${esc(s.msg)}</div></div>`}).join('')
 ||'<div class="card">لا توجد أجهزة</div>'}
function slide(i,k,v){const s=limState(DEV[i]);s[k]=+v;s.dirty=true;
 if(k==='down')$('dv'+i).textContent=limLabel(+v);else $('uv'+i).textContent=limLabel(+v);
 $('apply'+i).textContent=`تطبيق: تنزيل ${limLabel(s.down)} / رفع ${limLabel(s.up)}`}
async function applyLimit(i,down,up){const d=DEV[i],s=limState(d),btn=$('apply'+i),rst=$('reset'+i);
 btn.disabled=true;rst.disabled=true;btn.textContent='جارٍ التطبيق…';$('limMsg'+i).textContent='';
 try{await api('/api/limit',{mac:d.mac,ip:d.ip,down,up});
  s.down=s.ad=down;s.up=s.au=up;s.dirty=false;s.msg='تم التطبيق ✓';
  LIM[d.mac]={down,up};saveLim();renderDevices()}
 catch(e){s.msg='فشل: '+e.message;btn.disabled=false;rst.disabled=false;
  btn.textContent='فشل — حاول تاني';$('limMsg'+i).textContent=s.msg}}
async function limit(i){const s=limState(DEV[i]);applyLimit(i,s.down,s.up)}
async function resetLimit(i){const s=limState(DEV[i]);s.down=0;s.up=0;applyLimit(i,0,0)}

let QUOTA={total:0,manualUsed:0,custom:{},manualDev:{},renewDay:0,autoCut:false,exempt:{},period:'',cutBlocked:{},pendingUnblock:[]};
try{Object.assign(QUOTA,JSON.parse(localStorage.getItem('router-quota')||'{}'))}catch(e){}
function saveQuotaLS(){try{localStorage.setItem('router-quota',JSON.stringify(QUOTA))}catch(e){}}
function fillQuotaInputs(){const t=$('qTotal'),u=$('qUsed');if(t)t.value=QUOTA.total||'';if(u)u.value=QUOTA.total?Math.max(0,QUOTA.total-QUOTA.manualUsed):'';
 const r=$('qRenew'),a=$('qAutoCut');if(r)r.value=QUOTA.renewDay||'';if(a)a.checked=!!QUOTA.autoCut}
function saveQuota(){QUOTA.total=Math.max(0,+$('qTotal').value||0);
 QUOTA.manualUsed=Math.max(0,QUOTA.total-Math.min(QUOTA.total,Math.max(0,+$('qUsed').value||0)));
 QUOTA.renewDay=Math.min(28,Math.max(0,+$('qRenew').value||0));
 const wantCut=$('qAutoCut').checked;
 if(wantCut&&!QUOTA.autoCut&&!confirm('تشغيل القطع؟ أول ما تدخل استهلاك يخلّص حصة جهاز هيتحظر من الراوتر. الراوتر مش بيعدّ لوحده. جهازك الحالي (iPhone) مستثنى تلقائيًا.')){$('qAutoCut').checked=false;return}
 QUOTA.autoCut=wantCut;saveQuotaLS();
 $('qMsg').textContent='اتحفظ. شوف التقسيم والدوائر في تبويب الاستهلاك.';refresh()}
const QCOLORS=['#2fbf9b','#b07d10','#38618c','#7c5cbf','#d64541','#2fbf9b','#b07d10','#38618c'];
function donut(pct,color,size,center,sub){const r=42,c=2*Math.PI*r,p=Math.max(0,Math.min(100,pct));
 return `<div class="donut" style="width:${size}px;height:${size}px"><svg width="${size}" height="${size}" viewBox="0 0 100 100">
 <circle cx="50" cy="50" r="${r}" fill="none" stroke="#EFECE6" stroke-width="11"/>
 <circle cx="50" cy="50" r="${r}" fill="none" stroke="${color}" stroke-width="11" stroke-linecap="round"
 stroke-dasharray="${(c*p/100).toFixed(1)} ${c.toFixed(1)}" transform="rotate(-90 50 50)"/></svg>
 <div class="ctr"><b>${center}</b><span>${sub}</span></div></div>`}
function fmtGB(v){return (+v).toFixed(v>=100?0:1)+' GB'}
function setCustom(i,v){const d=DEV[i];if(v==='')delete QUOTA.custom[d.mac];
 else QUOTA.custom[d.mac]=Math.max(0,+v||0);saveQuotaLS();refresh()}
function setManualDev(i,v){const d=DEV[i];if(v==='')delete QUOTA.manualDev[d.mac];
 else QUOTA.manualDev[d.mac]=Math.max(0,+v||0);saveQuotaLS();refresh()}
function quotaPeriod(){if(!QUOTA.renewDay)return '';const d=new Date();
 const y=d.getFullYear(),m=d.getMonth()+(d.getDate()>=QUOTA.renewDay?1:0);
 return y+'-'+m}
function quotaResetCheck(){const p=quotaPeriod();if(!p)return;
 if(QUOTA.period&&QUOTA.period!==p){QUOTA.manualUsed=0;QUOTA.manualDev={};
  QUOTA.pendingUnblock=Object.keys(QUOTA.cutBlocked||{});QUOTA.cutBlocked={};CUTDONE.clear()}
 QUOTA.period=p;saveQuotaLS()}
function setExempt(i,v){const d=DEV[i];if(v)QUOTA.exempt[d.mac]=1;else delete QUOTA.exempt[d.mac];
 saveQuotaLS();refresh()}
let CUTDONE=new Set();
async function checkAutoCut(wan){
 if(QUOTA.pendingUnblock&&QUOTA.pendingUnblock.length){
  for(const mac of[...QUOTA.pendingUnblock]){
   try{await api('/api/block',{mac,blocked:false});
    QUOTA.pendingUnblock=QUOTA.pendingUnblock.filter(m=>m!==mac)}catch(e){}}
  saveQuotaLS();if(!QUOTA.pendingUnblock.length)refresh()}
 if(!QUOTA.autoCut||!QUOTA.total)return;
 const wanGB=wan.month>=0?wan.month/1073741824:-1;
 const used=wanGB>=0?wanGB:QUOTA.manualUsed;
 const on=DEV.filter(d=>d.active);
 const customSum=on.reduce((s,d)=>s+(QUOTA.custom[d.mac]||0),0);
 const equal=Math.max(0,(QUOTA.total-customSum)/Math.max(1,on.filter(d=>!(d.mac in QUOTA.custom)).length));
 for(const d of on){if(d.blocked||QUOTA.exempt[d.mac]||CUTDONE.has(d.mac)||/iphone/i.test(d.name))continue;
  const alloc=d.mac in QUOTA.custom?QUOTA.custom[d.mac]:equal;
  const devGB=d.usage.month>=0?d.usage.month/1073741824:-1;
  const dUsed=devGB>=0?devGB:(QUOTA.manualDev[d.mac]||0);
  if(alloc>0&&dUsed>=alloc){CUTDONE.add(d.mac);
   try{await api('/api/block',{mac:d.mac,blocked:true});QUOTA.cutBlocked[d.mac]=1;saveQuotaLS();refresh()}catch(e){CUTDONE.delete(d.mac)}}}}
function quotaHTML(wan){quotaResetCheck();if(!QUOTA.total)return '<div class="card"><div class="name">تقسيم الجيجات</div><div class="sub">حط إجمالي الباقة والمتبقي الرسمي من حسابك في WE من الإعدادات. الراوتر مش بيعدّ كل جهاز.</div></div>';
 const wanGB=wan.month>=0?wan.month/1073741824:-1;
 const used=wanGB>=0?wanGB:QUOTA.manualUsed, manual=wanGB<0;
 const remaining=Math.max(0,QUOTA.total-used);
 const on=DEV.filter(d=>d.active), n=Math.max(1,on.length);
 const customSum=on.reduce((s,d)=>s+(QUOTA.custom[d.mac]||0),0);
 const equal=Math.max(0,(QUOTA.total-customSum)/Math.max(1,on.filter(d=>!(d.mac in QUOTA.custom)).length));
 const totalPct=QUOTA.total?used/QUOTA.total*100:0;
 let h=`<div class="card"><div class="name">النت الكلي</div><div class="donutWrap">
 ${donut(totalPct,'#2fbf9b',150,fmtGB(remaining),'متبقي')}
 <div><div class="gb">الباقة <b>${fmtGB(QUOTA.total)}</b></div>
 <div class="gb">المستخدم <b>${fmtGB(used)}</b> (${totalPct.toFixed(0)}%)${manual?' <span class="badge">يدوي</span>':''}</div>
 <div class="gb" style="font-size:22px">لسه <b>${fmtGB(remaining)}</b></div><div class="gb">على <b>${on.length}</b> متصل</div>
 ${manual?'<div class="sub">المتبقي ده من حسابك الرسمي في WE ومدخل في الإعدادات، مش عدّ من الراوتر ومش رقم مخترع.</div>':''}
 </div></div></div>`;
 h+='<div class="qgrid">'+on.map(d=>{const i=DEV.indexOf(d);
  const alloc=d.mac in QUOTA.custom?QUOTA.custom[d.mac]:equal;
  const devGB=d.usage.month>=0?d.usage.month/1073741824:-1;
  const dUsed=devGB>=0?devGB:(QUOTA.manualDev[d.mac]||0), dManual=devGB<0;
  const pct=alloc>0?dUsed/alloc*100:0, left=Math.max(0,alloc-dUsed);
  return `<div class="card"><div class="donutWrap">
  ${donut(pct,QCOLORS[i%QCOLORS.length],118,fmtGB(left),'متبقي له')}
  <div><div class="name">${esc(NAMES[d.mac]||d.name)}</div>
  <div class="gb">نصيبه <b>${fmtGB(alloc)}</b></div>
  <div class="gb">استهلك <b>${fmtGB(dUsed)}</b> (${pct.toFixed(0)}%)${dManual?' <span class="badge">يدوي</span>':''}${pct>=100?' <span class="badge">خلصت حصته</span>':pct>=80?' <span class="badge">قربت تخلص</span>':''}</div>
  <label style="display:flex;gap:8px;align-items:center;font-size:13px"><input type="checkbox" style="width:auto" ${QUOTA.exempt[d.mac]?'checked':''} onchange="setExempt(${i},this.checked)"> مستثنى من القطع</label>${/iphone/i.test(d.name)?' <span class="badge">جهازك الحالي — مستثنى تلقائيًا</span>':''}
  <div class="qin"><span>تخصيص GB</span><input type="number" min="0" step="any" inputmode="decimal" placeholder="${equal.toFixed(1)}" value="${d.mac in QUOTA.custom?QUOTA.custom[d.mac]:''}" onchange="setCustom(${i},this.value)"></div>
  ${dManual?`<div class="qin"><span>استهلك يدوي GB</span><input type="number" min="0" step="any" inputmode="decimal" value="${QUOTA.manualDev[d.mac]||''}" onchange="setManualDev(${i},this.value)"></div>`:''}
  </div></div></div>`}).join('')+'</div>';
 return h}

function renderUsage(wan){const perDev=DEV.some(d=>d.usage.all>=0);
 const note=wan.all<0&&!perDev?'<div class="card">اتأكدنا من تشخيص راوترك: الفيرموير ده مفيهوش عدّادات استهلاك لكل جهاز، فاستهلاك كل جهاز مش متاح، والمتبقي الكلي بييجي من حسابك في WE.</div>':(perDev?'':'<div class="card">إجمالي الشبكة فقط: استهلاك كل جهاز لوحده غير متاح في فيرموير هذا الراوتر.</div>');
 $('tab-usage').innerHTML=quotaHTML(wan)+note+`<div class="card"><div class="name">إجمالي الشبكة</div>
 <div class="gb">اليوم <b>${gb(wan.today)}</b> · الشهر <b>${gb(wan.month)}</b> · الإجمالي <b>${gb(wan.all)}</b></div></div>`+
 DEV.map(d=>`<div class="card"><div class="name">${esc(d.name)}</div>
 <div class="gb">اليوم <b>${gb(d.usage.today)}</b> · الشهر <b>${gb(d.usage.month)}</b> · الإجمالي <b>${gb(d.usage.all)}</b></div></div>`).join('')}
function esc(s){return String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
function renderBlocked(){$('tab-blocked').innerHTML=BLOCKED.length?BLOCKED.map((b,i)=>`<div class="card">
 <div class="dev"><div><div class="name">${esc(b.name)}</div>
 <div class="meta">${esc(b.mac)} · ${b.online?'متصل الآن':'غير متصل'}</div></div>
 <button class="small ghost" onclick="unblockRule(${i})">فك الحظر</button></div></div>`).join('')
 :'<div class="card">مفيش أجهزة محظورة</div>'}
async function unblockRule(i){const b=BLOCKED[i];try{await api('/api/block',{mac:b.mac,index:b.index,blocked:false});refresh()}
 catch(e){alert(e.message)}}
function renameDev(i){const d=DEV[i];const v=prompt('اسم الجهاز عندك (محلي على جهازك بس):',NAMES[d.mac]||d.name);
 if(v===null)return;if(v.trim())NAMES[d.mac]=v.trim();else delete NAMES[d.mac];
 try{localStorage.setItem('router-names',JSON.stringify(NAMES))}catch(e){}renderDevices();renderBlocked()}
async function block(i){const d=DEV[i];try{await api('/api/block',{mac:d.mac,blocked:!d.blocked});refresh()}
 catch(e){alert(e.message)}}
async function loadPppoe(){const el=$('tab-pppoe');el.innerHTML='<div class="sub">جارٍ القراءة…</div>';
 try{PP=await api('/api/pppoe');if(PP.diag)DIAG=PP.diag;if(!PP.interfaces.length){el.innerHTML='<div class="sub">لم يتم التعرف على إعدادات PPPoE في هذا الراوتر.</div>';return}
 const p=PP.interfaces[0];el.innerHTML=`<div><div class="sub">دي بيانات خط الإنترنت من الشركة، مش كلمة مرور الواي فاي.</div>
 <label>اسم المستخدم</label><input id="ppUser" value="${esc(p.user)}" dir="ltr">
 <label>كلمة المرور (اتركها فارغة للإبقاء على الحالية)</label><input id="ppPass" type="password">
 <label>VLAN</label><input id="ppVlan" type="number" value="${p.vlan>=0?p.vlan:''}">
 <label>MTU</label><input id="ppMtu" type="number" value="${p.mtu>0?p.mtu:''}">
 <label>VPI</label><input id="ppVpi" type="number" value="${p.vpi>=0?p.vpi:''}">
 <label>VCI</label><input id="ppVci" type="number" value="${p.vci>=0?p.vci:''}">
 <div class="err" id="ppMsg"></div><button onclick="savePppoe()">حفظ</button></div>`}
 catch(e){el.innerHTML='<div class="err">'+esc(e.message)+'</div>'}}
async function savePppoe(){if(!confirm('سيتم تغيير إعدادات الاتصال وقد ينقطع الإنترنت لحظيًا. متابعة؟'))return;
 $('ppMsg').textContent='جارٍ الحفظ والتحقق…';
 const num=id=>{const v=$(id).value;return v===''?null:+v};
 try{await api('/api/pppoe',{index:0,user:$('ppUser').value,pass:$('ppPass').value,
 vlan:num('ppVlan'),mtu:num('ppMtu'),vpi:num('ppVpi'),vci:num('ppVci'),confirm:true});
 $('ppMsg').innerHTML='<span class="ok">تم الحفظ والتحقق منه على الراوتر.</span>'}
 catch(e){$('ppMsg').textContent=e.message}}
let WIFI=[];
function wifiCard(w,i){const sec=(w.security||'').toUpperCase();
 const wpa3only=sec.includes('WPA3')&&!sec.includes('WPA2');
 return `<div class="wnet"><label>اسم الشبكة${w.band?' ('+esc(w.band)+')':''}</label>
   <input id="wfSsid${i}" value="${esc(w.ssid)}">
   <label>كلمة المرور (اتركها فارغة للإبقاء على الحالية)</label>
   <input id="wfPass${i}" type="password" ${w.hasPass?'':'disabled placeholder="غير معروفة في هذا الراوتر"'}>
   <div class="sub">وضع الأمان الحالي: <b>${esc(w.security||'غير معروف')}</b>${w.maxDev?' · أقصى أجهزة متصلة: <b>'+esc(w.maxDev)+'</b>':''}</div>
   ${wpa3only?'<div class="sub">الشبكة WPA3 بس، وموبايلات قديمة ممكن ترفض كلمة المرور الصح. جرّب WPA2 أو WPA2+WPA3 من تحت.</div>':''}
   <label>تغيير وضع الأمان</label>
   <select id="wfSec${i}"><option value="">الإبقاء على الحالي</option>
   <option value="wpa2">WPA2 فقط (توافق أوسع)</option>
   <option value="wpa2wpa3">WPA2 + WPA3 (توافق وأمان)</option></select>
   <button class="ghost" onclick="saveWifi(${i})">حفظ الشبكة دي</button></div>`}
async function loadWifi(){const el=$('wifiBox');if(!el)return;
 try{const j=await api('/api/wifi');WIFI=j.networks;if(j.diag)DIAG=j.diag;
  if(!WIFI.length){el.innerHTML='<div class="sub">لم يتم التعرف على إعدادات الواي فاي في هذا الراوتر لسه. انسخ التشخيص من تحت وابعهته عشان نربط حقول راوترك الحقيقية.</div>';return}
  let main=WIFI.findIndex(w=>!/guest/i.test(w.ssid));if(main<0)main=0;
  const others=WIFI.map((w,i)=>[w,i]).filter(([,i])=>i!==main);
  el.innerHTML='<div class="sub">الشبكة الأساسية</div>'+wifiCard(WIFI[main],main)+
   (others.length?`<details class="wmore"><summary>شبكات تانية (${others.length})</summary>`+
    others.map(([w,i])=>wifiCard(w,i)).join('')+'</details>':'')}
 catch(e){el.innerHTML='<div class="err">'+esc(e.message)+'</div>'}}
async function saveWifi(i){if(!confirm('تغيير الواي فاي هيفصل كل الأجهزة وهتحتاج توصل بالاسم/كلمة المرور الجديدة. متابعة؟'))return;
 $('wifiMsg').textContent='جارٍ الحفظ والتحقق…';
 try{await api('/api/wifi',{index:i,ssid:$('wfSsid'+i).value,pass:$('wfPass'+i).value,security:$('wfSec'+i).value,confirm:true});
  $('wifiMsg').innerHTML='<span class="ok">تم الحفظ والتحقق منه على الراوتر.</span>';loadWifi()}
 catch(e){$('wifiMsg').textContent=e.message}}
async function rebootRouter(){if(!confirm('إعادة تشغيل الراوتر؟ النت هيقطع حوالي دقيقة.'))return;
 $('wifiMsg').textContent='جارٍ إرسال أمر إعادة التشغيل…';
 try{await api('/api/reboot',{confirm:true});
  $('wifiMsg').innerHTML='<span class="ok">اترسل الأمر. لو النت ما قطعش خلال دقيقة يبقى الراوتر ما نفذش، جرّب من صفحة الراوتر.</span>'}
 catch(e){$('wifiMsg').textContent=e.message}}
let SCROLL={},CUR='devices';
function moveInd(){const b=document.querySelector('nav button.act'),i=$('navInd');if(!b||!i)return;
 i.style.width=(b.offsetWidth-28)+'px';
 i.style.transform='translateX('+(b.offsetLeft+14)+'px)'}
function tab(t){if(t==='pppoe')t='settings';try{localStorage.setItem('router-tab',t)}catch(e){}
 SCROLL[CUR]=window.scrollY;CUR=t;
 for(const x of['devices','blocked','usage','settings']){const el=$('tab-'+x);
  el.classList.toggle('hide',x!==t);el.classList.remove('enter');
  if(x===t){void el.offsetWidth;el.classList.add('enter')}}
 document.querySelectorAll('nav button').forEach(b=>{const on=b.dataset.t===t;
  b.classList.toggle('act',on);b.setAttribute('aria-current',on?'page':'false')});
 moveInd();window.scrollTo(0,SCROLL[t]||0);
 if(t==='settings')loadWifi();if(t==='devices'||t==='blocked'||t==='usage')refresh()}
window.addEventListener('resize',moveInd)
async function copyDiag(){await navigator.clipboard.writeText(DIAG).catch(()=>{});
 $('setMsg').textContent='تم نسخ التشخيص (أسماء الحقول فقط).'}
async function resetLedger(){if(!confirm('تصفير دفتر الاستهلاك؟'))return;
 await api('/api/reset-ledger',{});refresh();$('setMsg').textContent='تم التصفير.'}
setInterval(()=>{if(!$('main').classList.contains('hide'))refresh()},60000);
async function logout(){await api('/api/logout',{}).catch(()=>{});try{localStorage.removeItem('router-token')}catch(e){}location.reload()}
async function forgetLogin(){if(!confirm('حذف بيانات الدخول المحفوظة من الآيفون؟'))return;
 await api('/api/forget-login',{}).catch(()=>{});await api('/api/logout',{}).catch(()=>{});try{localStorage.removeItem('router-token')}catch(e){}location.reload()}
function enter(j){$('splash').classList.add('hide');$('login').classList.add('hide');
 $('main').classList.remove('hide');$('nav').classList.remove('hide');requestAnimationFrame(moveInd);
 if(j&&j.model)$('title').textContent=j.model;
 let last='devices';try{last=localStorage.getItem('router-tab')||'devices'}catch(e){}
 if(last!=='devices')tab(last);else refresh()}
(async()=>{try{enter(await api('/api/devices'));return}catch(e){}
 try{const sv=await api('/api/saved-login');
  if(sv.host){$('host').value=sv.host;$('user').value=sv.user;
   $('forgetBtn').classList.remove('hide');
   enter(await api('/api/saved-login',{}));return}}catch(e){showLogin(e.message);return}
 showLogin('')})();
</script></body></html>"""

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass  # never log (paths could carry sessionkeys)
    def handle(self):
        try: super().handle()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError):
            pass  # client (Safari/WKWebView) went away mid-request; keep serving
    def _json(self, code, obj, cookie=None):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if cookie: self.send_header("Set-Cookie", cookie)
        self.end_headers()
        try: self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError): pass
    def _body(self):
        n = int(self.headers.get("Content-Length", 0))
        return json.loads(self.rfile.read(n) or b"{}")
    def _session(self):
        m = re.search(r"router_session=([^;]+)", self.headers.get("Cookie", ""))
        tok = m.group(1) if m else self.headers.get("X-Session", "")
        s = APP.sessions.get(tok) if tok else None
        if s: s["last"] = time.time(); return s
        if self.path.startswith("/api/") and self.path not in (
                "/api/logout", "/api/logout-beacon", "/api/forget-login", "/api/login"):
            sv = load_saved_login()
            if sv:
                for old in APP.sessions.values():
                    if old["host"] == sv["host"]: return old
                try:
                    c = ZyxelClient(sv["host"]); c.login(sv["user"], sv["pass"], auto=True)
                    APP.new_session(c, sv["host"], sv["user"], sv["pass"])
                    return list(APP.sessions.values())[-1]
                except Exception: pass
        return None  # session stays until Abdo taps logout himself
    @staticmethod
    def _with_router(s, fn):
        """Reuse the live router session; re-login only if it went stale.
        No auto-logout: Abdo ends the session with the logout button."""
        c = s["client"]
        if not c.session_key: c.login(s["user"], s["pass"], auto=True)
        return fn(c)
    def do_GET(self):
        if self.path == "/":
            body = UI.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try: self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError): pass
            return
        if self.path == "/api/saved-login":
            sv = load_saved_login()
            return self._json(200, {"host": sv["host"], "user": sv["user"]} if sv else {})
        s = self._session()
        if not s: return self._json(401, {"error": "سجّل الدخول أولًا."})
        try:
            if self.path == "/api/devices":
                def work(c):
                    devices = c.devices(); APP.record_usage(c, devices)
                    rules = [r for r in c.block_rules() if r["enabled"] and r["mac"] and
                             (r["name"].startswith(("RouterBlock-","AbdoBlock-"))
                              or r["target"].lower() == "drop")]
                    blocked = {r["mac"] for r in rules} | {d["mac"] for d in devices if d.get("net_blocked")}
                    names = {d["mac"]: d["name"] for d in devices}
                    seen, blocked_list = set(), []
                    for r in rules:
                        if r["mac"] in seen: continue
                        seen.add(r["mac"])
                        blocked_list.append({"mac": r["mac"], "index": r["index"],
                            "name": names.get(r["mac"], r["name"] or r["mac"]),
                            "online": r["mac"] in names})
                    for d in devices:
                        if d.get("net_blocked") and d["mac"] not in seen:
                            seen.add(d["mac"])
                            blocked_list.append({"mac": d["mac"], "index": None,
                                "name": d["name"], "online": True})
                    for d in devices:
                        d["blocked"] = d["mac"] in blocked
                        d["usage"] = APP.ledger.totals(d["mac"])
                    line = {}
                    try:
                        raw = c.dal_get("cardpage_status", timeout=3, retry=False).get("Object") or []
                        o = raw[0] if raw and isinstance(raw[0], dict) else {}
                        for src, dst in (("DownstreamCurrRate","down"),("UpstreamCurrRate","up"),
                                         ("SSID","ssid"),("DSLUpTime","dsl_up"),("ConnectionUptime","conn_up")):
                            if o.get(src) not in (None, ""): line[dst] = o[src]
                    except Exception: pass
                    return {"devices": devices, "blocked": blocked_list, "line": line, "diag": c.diag,
                            "wan": APP.ledger.totals("WAN")}
                return self._json(200, self._with_router(s, work))
            if self.path == "/api/pppoe":
                def work(c):
                    ifs = c.pppoe_interfaces(); s["pppoe"] = ifs
                    return {"interfaces": [
                        {k: i[k] for k in ("name","user","vlan","mtu","vpi","vci")} for i in ifs],
                        "diag": (c.diag + "\n" + c.pppoe_diag).strip()}
                return self._json(200, self._with_router(s, work))
            if self.path == "/api/wifi":
                def work(c):
                    nets = c.wifi_networks(); s["wifi"] = nets
                    return {"networks": [
                        {"ssid": n["ssid"], "band": n["band"],
                         "security": n.get("security",""), "maxDev": n.get("maxDev"),
                         "hasPass": bool(n["passKey"])} for n in nets],
                        "diag": (c.diag + "\n" + c.wifi_diag).strip()}
                return self._json(200, self._with_router(s, work))
        except Exception as e:
            return self._json(502, {"error": str(e)})
        return self._json(404, {"error": "غير موجود"})
    def do_POST(self):
        try: data = self._body()
        except Exception: return self._json(400, {"error": "طلب غير صالح"})
        if self.path == "/api/forget-login":
            forget_saved_login(); return self._json(200, {"ok": True})
        if self.path == "/api/saved-login":
            sv = load_saved_login()
            if not sv: return self._json(404, {"error": "لا توجد بيانات دخول محفوظة."})
            data = {"host": sv["host"], "user": sv["user"], "pass": sv["pass"], "_auto": True}
            self.path = "/api/login"
        if self.path == "/api/login":
            host = str(data.get("host", "")).strip()
            if not host: return self._json(400, {"error": "أدخل عنوان الراوتر."})
            for tok, old in list(APP.sessions.items()):
                if old["host"] == host:
                    old["client"].logout(); APP.sessions.pop(tok, None)
            c = ZyxelClient(host, https=bool(data.get("https")))
            try:
                c.login(str(data.get("user", "")), str(data.get("pass", "")), auto=bool(data.get("_auto")))
                model = ""
                try:
                    st = c.status()
                    model = str(st.get("ModelName", st.get("ProductClass",
                                st.get("X_ZYXEL_ModelName", ""))))
                except Exception: pass
                save_saved_login(host, str(data.get("user", "")), str(data.get("pass", "")))
                token = APP.new_session(c, host, str(data.get("user", "")),
                                        str(data.get("pass", "")))
                return self._json(200, {"ok": True, "model": model, "token": token},
                    cookie=f"router_session={token}; HttpOnly; Path=/; SameSite=Strict")
            except Exception as e:
                return self._json(401, {"error": str(e)})
        s = self._session()
        if self.path in ("/api/logout", "/api/logout-beacon"):
            if s: s["client"].logout()
            m = re.search(r"router_session=([^;]+)", self.headers.get("Cookie", ""))
            if m: APP.sessions.pop(m.group(1), None)
            return self._json(200, {"ok": True})
        if not s: return self._json(401, {"error": "سجّل الدخول أولًا."})
        try:
            if self.path == "/api/block":
                if data.get("blocked"):
                    self._with_router(s, lambda c: c.block(str(data["mac"])))
                else:
                    idx = data.get("index")
                    self._with_router(s, lambda c: c.unblock(
                        str(data.get("mac","")), int(idx) if idx is not None else None))
            elif self.path == "/api/limit":
                down, up = int(data.get("down", 0)), int(data.get("up", 0))
                if not (0 <= down <= 30 and 0 <= up <= 30):
                    return self._json(400, {"error": "الحد من 0 إلى 30 ميجا."})
                self._with_router(s, lambda c: c.set_limit(
                    str(data["mac"]), str(data.get("ip", "")), down, up))
            elif self.path == "/api/pppoe":
                if not data.get("confirm"):
                    return self._json(400, {"error": "يلزم التأكيد قبل تغيير PPPoE."})
                def work(c):
                    ifs = s.get("pppoe") or c.pppoe_interfaces()
                    idx = int(data.get("index", 0))
                    if idx >= len(ifs):
                        raise RouterError("لم يتم التعرف على إعدادات PPPoE.")
                    c.update_pppoe(ifs[idx], str(data.get("user", "")),
                                   str(data.get("pass", "")), data.get("vlan"),
                                   data.get("mtu"), data.get("vpi"), data.get("vci"))
                    s["pppoe"] = None
                self._with_router(s, work)
            elif self.path == "/api/wifi":
                if not data.get("confirm"):
                    return self._json(400, {"error": "يلزم التأكيد قبل تغيير الواي فاي."})
                def work(c):
                    nets = s.get("wifi") or c.wifi_networks()
                    idx = int(data.get("index", 0))
                    if idx >= len(nets):
                        raise RouterError("لم يتم التعرف على إعدادات الواي فاي. انسخ التشخيص وابعهته.")
                    c.update_wifi(nets[idx], str(data.get("ssid", "")),
                                  str(data.get("pass", "")),
                                  str(data.get("security", "")) or None)
                    s["wifi"] = None
                self._with_router(s, work)
            elif self.path == "/api/reboot":
                if not data.get("confirm"):
                    return self._json(400, {"error": "يلزم التأكيد قبل إعادة التشغيل."})
                self._with_router(s, lambda c: c.reboot())
            elif self.path == "/api/reset-ledger":
                APP.ledger.reset()
            else:
                return self._json(404, {"error": "غير موجود"})
            return self._json(200, {"ok": True})
        except Exception as e:
            return self._json(502, {"error": str(e)})

class Server(HTTPServer):
    daemon_threads = True
    def handle_error(self, request, client_address):
        pass  # WKWebView drops polls; never crash/print tracebacks for that

def main():
    server = Server(("127.0.0.1", PORT), Handler)
    url = f"http://127.0.0.1:{PORT}"
    print(f"Router iPhone: {url}")
    # iOS suspends a-Shell in background, so Safari cannot reach this server.
    # Open the UI in a-Shell's own internal browser (same app, foreground).
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    opened = False
    if os.environ.get("TERM_PROGRAM") == "a-Shell" or "a-Shell" in os.environ.get("APPNAME", ""):
        try:
            subprocess.run(["internalbrowser", url], capture_output=True, timeout=10)
            opened = True
        except Exception:
            pass
    if opened:
        print("اتفتحت الواجهة جوه a-Shell. للرجوع للترمينال دوس زرار الترمينال فوق.")
    else:
        print(f"افتح الواجهة بأمر: internalbrowser {url}")
    print("Ctrl+C للإيقاف.")
    try:
        while t.is_alive(): t.join(1)
    except KeyboardInterrupt:
        server.shutdown()

if __name__ == "__main__":
    main()
