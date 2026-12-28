package com.abdo.router40;

import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * Client for the Zyxel VMG3625-T50B (WE) web-configurator DAL API.
 * Protocol (public, from Zyxel GUI behaviour): fetch RSA public key,
 * AES-256-CBC encrypted login with the AES key RSA-encrypted, then
 * /cgi-bin/DAL?oid=... reads/writes with a rotating sessionkey.
 * Only ever talks to the router address the user entered, on his LAN.
 */
public class ZyxelClient {
    private final String base;
    private final CookieManager cookies = new CookieManager(null, CookiePolicy.ACCEPT_ALL);
    private byte[] aesKey;
    private String sessionKey;
    public long wanSent=-1, wanReceived=-1;
    public String diagKeys="";
    private final SecureRandom random = new SecureRandom();

    public ZyxelClient(String host, boolean https) {
        String h = host.trim();
        if (h.startsWith("http://")) h = h.substring(7);
        if (h.startsWith("https://")) h = h.substring(8);
        while (h.endsWith("/")) h = h.substring(0, h.length() - 1);
        this.base = (https ? "https://" : "http://") + h;
    }

    /** Login failure with a kind, so a busy/locked/protocol refusal is never
     *  mislabelled as a wrong password. Message is user-ready Arabic. */
    public static class LoginException extends Exception {
        public enum Kind { BAD_CREDENTIALS, SESSION_BUSY, LOCKED, TIMEOUT, PROTOCOL }
        public final Kind kind;
        public final String routerResult;
        LoginException(Kind kind, String routerResult, String message) {
            super(message); this.kind = kind; this.routerResult = routerResult;
        }
        boolean retryable() { return kind == Kind.SESSION_BUSY || kind == Kind.PROTOCOL; }
    }

    static LoginException classifyLogin(String result) {
        String r = result == null ? "" : result.trim();
        String u = r.toUpperCase(java.util.Locale.US);
        String code = r.isEmpty() ? "" : " (" + r + ")";
        if (u.contains("ALREADY") || u.contains("BUSY") || u.contains("IN_USE")
                || u.contains("INUSE") || u.contains("ANOTHER") || u.contains("MAX")
                || u.contains("SESSION") || u.contains("LOGGED"))
            return new LoginException(LoginException.Kind.SESSION_BUSY, r,
                "الراوتر مشغول بجلسة دخول أخرى. أغلق صفحة الراوتر في المتصفح أو انتظر قليلًا ثم حاول مرة أخرى." + code);
        if (u.contains("LOCK") || u.contains("CAPTCHA") || u.contains("VERIFY")
                || u.contains("TOO_MANY") || u.contains("LIMIT") || u.contains("BLOCK"))
            return new LoginException(LoginException.Kind.LOCKED, r,
                "أوقف الراوتر محاولات الدخول مؤقتًا. انتظر بضع دقائق ثم حاول مرة أخرى." + code);
        if (u.contains("PASSWORD") || u.contains("PASSWD") || u.contains("ACCOUNT")
                || u.contains("CREDENTIAL") || u.contains("INVALID_USER")
                || u.contains("AUTH_FAIL") || u.contains("LOGIN_FAIL"))
            return new LoginException(LoginException.Kind.BAD_CREDENTIALS, r,
                "اسم المستخدم أو كلمة المرور غير صحيحة." + code);
        // Unknown/generic refusal (incl. empty): do not claim the password is wrong.
        return new LoginException(LoginException.Kind.PROTOCOL, r,
            "رفض الراوتر تسجيل الدخول لسبب غير واضح، وليس بالضرورة كلمة المرور. حاول مرة أخرى." + code);
    }

    public static class Device {
        public String name = "", ip = "", mac = "", type = "", ssid = "";
        public boolean active;
        public long bytesSent = -1, bytesReceived = -1;
    }

    public static class BlockRule {
        public String name = "", mac = "";
        public int index = -1;
        public boolean enabled;
    }

    // ---------- low level ----------

    private HttpURLConnection open(String path, String method) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(base + path).openConnection();
        if (c instanceof HttpsURLConnection) {
            // Router uses a self-signed cert on the LAN; user typed the address himself.
            TrustManager[] tm = {new X509TrustManager() {
                public void checkClientTrusted(X509Certificate[] x, String a) {}
                public void checkServerTrusted(X509Certificate[] x, String a) {}
                public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            }};
            SSLContext sc = SSLContext.getInstance("TLS");
            sc.init(null, tm, random);
            ((HttpsURLConnection) c).setSSLSocketFactory(sc.getSocketFactory());
            ((HttpsURLConnection) c).setHostnameVerifier((HostnameVerifier) (h, s) -> true);
        }
        c.setRequestMethod(method);
        c.setConnectTimeout(3000);
        c.setReadTimeout(6000);
        c.setRequestProperty("Accept", "application/json, text/plain, */*");
        c.setRequestProperty("Connection", "keep-alive");
        c.setRequestProperty("If-Modified-Since", "Thu, 01 Jun 1970 00:00:00 GMT");
        StringBuilder ck = new StringBuilder();
        for (java.net.HttpCookie cookie : cookies.getCookieStore().getCookies()) {
            if (ck.length() > 0) ck.append("; ");
            ck.append(cookie.getName()).append("=").append(cookie.getValue());
        }
        if (ck.length() > 0) c.setRequestProperty("Cookie", ck.toString());
        if (sessionKey != null) c.setRequestProperty("CSRFToken", sessionKey);
        return c;
    }

    // protected so tests can substitute an in-process mock router transport.
    protected String send(String path, String method, String body) throws Exception {
        HttpURLConnection c = open(path, method);
        if (body != null) {
            c.setDoOutput(true);
            c.setRequestProperty("Content-Type", "application/json");
            try (OutputStream os = c.getOutputStream()) {
                os.write(body.getBytes(StandardCharsets.UTF_8));
            }
        }
        int code = c.getResponseCode();
        List<String> setCookies = c.getHeaderFields().get("Set-Cookie");
        if (setCookies != null) {
            for (String sc : setCookies) {
                try { cookies.getCookieStore().add(null, java.net.HttpCookie.parse(sc).get(0)); }
                catch (Exception ignored) {}
            }
        }
        InputStream in = code >= 400 ? c.getErrorStream() : c.getInputStream();
        StringBuilder sb = new StringBuilder();
        if (in != null) {
            try (BufferedReader r = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
                String line;
                while ((line = r.readLine()) != null) sb.append(line);
            }
        }
        if (code >= 400) throw new Exception("HTTP " + code + " من الراوتر");
        return sb.toString();
    }

    private JSONObject encryptPayload(JSONObject plain) throws Exception {
        byte[] iv = new byte[32];
        random.nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(aesKey, "AES"),
                new IvParameterSpec(iv, 0, 16));
        byte[] ct = cipher.doFinal(plain.toString().getBytes(StandardCharsets.UTF_8));
        JSONObject out = new JSONObject();
        out.put("content", Base64.encodeToString(ct, Base64.NO_WRAP));
        out.put("iv", Base64.encodeToString(iv, Base64.NO_WRAP));
        return out;
    }

    private JSONObject decryptMaybe(String text) throws Exception {
        JSONObject o = new JSONObject(text);
        if (o.has("content") && o.has("iv") && aesKey != null) {
            byte[] iv = Base64.decode(o.getString("iv"), Base64.DEFAULT);
            byte[] ct = Base64.decode(o.getString("content"), Base64.DEFAULT);
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesKey, "AES"),
                    new IvParameterSpec(iv, 0, 16));
            o = new JSONObject(new String(cipher.doFinal(ct), StandardCharsets.UTF_8));
        }
        if (o.has("sessionkey")) {
            String sk = o.optString("sessionkey", "");
            if (!sk.isEmpty()) sessionKey = sk;
        }
        return o;
    }

    // ---------- session ----------

    public void login(String user, String pass) throws Exception {
        // Username: trim only (case is significant; UI disables autocapitalize).
        // Password: exact, except CR/LF a paste may add at the ends.
        String u = user == null ? "" : user.trim();
        String p = pass == null ? "" : pass.replaceAll("^[\\r\\n]+|[\\r\\n]+$", "");
        LoginException last = null;
        for (int attempt = 0; attempt < 2; attempt++) {
            try { loginOnce(u, p); return; }
            catch (LoginException e) {
                last = e;
                // Never retry a wrong password or a lockout: that only feeds
                // the router's failed-attempt counter. Busy/protocol refusals
                // (stale web session, rotated RSA key, garbled reply) get one
                // retry with fresh cookies, AES key and RSA key fetch.
                if (!e.retryable() || attempt == 1) throw e;
                try { Thread.sleep(250); } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt(); throw e; }
            }
        }
        throw last;
    }

    private void loginOnce(String user, String pass) throws Exception {
        cookies.getCookieStore().removeAll();
        sessionKey = null; aesKey = null;
        // v2.7: skip two sequential warm-up GETs; RSA key is the first request.
        JSONObject keyResp;
        try {
            keyResp = new JSONObject(send("/getRSAPublickKey", "GET", null));
        } catch (java.net.SocketTimeoutException e) {
            throw new LoginException(LoginException.Kind.TIMEOUT, "",
                "لم يستجب الراوتر. تأكد من الاتصال بالشبكة نفسها ثم حاول مرة أخرى.");
        } catch (Exception e) {
            throw new LoginException(LoginException.Kind.PROTOCOL, "",
                "تعذر بدء تسجيل الدخول مع الراوتر. حاول مرة أخرى.");
        }
        String pem = keyResp.optString("RSAPublicKey", "").replace("\\/", "/")
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replace("-----BEGIN RSA PUBLIC KEY-----", "")
                .replace("-----END RSA PUBLIC KEY-----", "")
                .replaceAll("\\s", "");
        if (pem.isEmpty()) throw new LoginException(LoginException.Kind.PROTOCOL, "",
            "لم يرسل الراوتر مفتاح الدخول. حاول مرة أخرى.");
        byte[] der = Base64.decode(pem, Base64.DEFAULT);
        RSAPublicKey pub;
        try {
            pub = (RSAPublicKey) KeyFactory.getInstance("RSA")
                    .generatePublic(new X509EncodedKeySpec(der));
        } catch (Exception e) {
            pub = (RSAPublicKey) KeyFactory.getInstance("RSA")
                    .generatePublic(new java.security.spec.RSAPublicKeySpec(
                            new java.math.BigInteger(1, der), java.math.BigInteger.valueOf(65537)));
        }
        aesKey = new byte[32];
        random.nextBytes(aesKey);
        JSONObject plain = new JSONObject();
        plain.put("Input_Account", user);
        plain.put("Input_Passwd", Base64.encodeToString(pass.getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP));
        plain.put("currLang", "en");
        plain.put("RememberPassword", 0);
        plain.put("SHA512_password", false);
        JSONObject payload = encryptPayload(plain);
        Cipher rsa = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        rsa.init(Cipher.ENCRYPT_MODE, pub);
        byte[] encKey = rsa.doFinal(Base64.encodeToString(aesKey, Base64.NO_WRAP)
                .getBytes(StandardCharsets.US_ASCII));
        payload.put("key", Base64.encodeToString(encKey, Base64.NO_WRAP));
        JSONObject res;
        try {
            res = decryptMaybe(send("/UserLogin", "POST", payload.toString()));
        } catch (java.net.SocketTimeoutException e) {
            throw new LoginException(LoginException.Kind.TIMEOUT, "",
                "لم يستجب الراوتر أثناء تسجيل الدخول. حاول مرة أخرى.");
        } catch (Exception e) {
            // Garbled/undecryptable reply (e.g. RSA key rotated mid-login):
            // protocol problem, not evidence the password is wrong.
            throw new LoginException(LoginException.Kind.PROTOCOL, "",
                "وصل رد غير مفهوم من الراوتر أثناء تسجيل الدخول. حاول مرة أخرى.");
        }
        String result = res.optString("result", "");
        boolean ok = result.toUpperCase(java.util.Locale.US).contains("SUCCESS")
                || (sessionKey != null && !sessionKey.isEmpty());
        if (!ok) throw classifyLogin(result);
        if (sessionKey == null || sessionKey.isEmpty()) {
            throw new LoginException(LoginException.Kind.PROTOCOL, result,
                "قبل الراوتر الدخول لكنه لم يُنشئ جلسة. حاول مرة أخرى.");
        }
    }

    public void logout() {
        try { send("/cgi-bin/UserLogout", "POST", null); } catch (Exception ignored) {}
        sessionKey = null;
    }

    private JSONObject dalGet(String oid) throws Exception {
        String path = "/cgi-bin/DAL?oid=" + oid + "&sessionkey=" + sessionKey;
        JSONObject res = decryptMaybe(send(path, "GET", null));
        return res;
    }

    private JSONObject dalWrite(String method, String oid, Integer index, JSONObject data) throws Exception {
        String path = "/cgi-bin/DAL?oid=" + oid + "&sessionkey=" + sessionKey;
        if (index != null) path += "&Index=" + index;
        JSONObject payload = encryptPayload(data);
        JSONObject res = decryptMaybe(send(path, method, payload.toString()));
        if (!"ZCFG_SUCCESS".equals(res.optString("result"))) {
            throw new Exception("الراوتر رفض العملية: " + res.optString("result", "unknown"));
        }
        return res;
    }

    // ---------- features ----------

    // ---- usage/active parsing helpers (firmware field names vary) ----
    static boolean boolField(JSONObject h, String... names) {
        for (String n : names) if (h.has(n)) {
            Object v = h.opt(n);
            if (v instanceof Boolean) return (Boolean) v;
            String t = String.valueOf(v).trim().toLowerCase(java.util.Locale.US);
            if (t.equals("true")||t.equals("1")||t.equals("yes")||t.equals("active")
                    ||t.equals("connected")||t.equals("online")||t.equals("up")) return true;
            if (t.equals("false")||t.equals("0")||t.equals("no")||t.equals("inactive")
                    ||t.equals("disconnected")||t.equals("offline")||t.equals("down")) return false;
        }
        return false;
    }
    static boolean hasBoolField(JSONObject h, String... names) {
        for (String n : names) if (h.has(n)) return true; return false;
    }
    static long longField(JSONObject h, String... names) {
        for (String n : names) if (h.has(n)) {
            Object v = h.opt(n);
            try {
                if (v instanceof Number) return ((Number) v).longValue();
                String t = String.valueOf(v).trim().replace(",","");
                if (!t.isEmpty()) return (long) Double.parseDouble(t);
            } catch (Exception ignored) {}
        }
        return -1;
    }
    static final String[] SENT_FIELDS = {"X_ZYXEL_BytesSent","BytesSent","TxBytes","TXBytes",
        "TransmitBytes","BytesTransmitted","SentBytes","UploadBytes","X_ZYXEL_TxBytes",
        "X_ZYXEL_TransmitBytes","TxByte","BytesTx","OutBytes","OutputBytes"};
    static final String[] RECV_FIELDS = {"X_ZYXEL_BytesReceived","BytesReceived","RxBytes","RXBytes",
        "ReceiveBytes","BytesReceivedTotal","ReceivedBytes","DownloadBytes","X_ZYXEL_RxBytes",
        "X_ZYXEL_ReceiveBytes","RxByte","BytesRx","InBytes","InputBytes"};
    static String macOf(JSONObject h) {
        for (String n : new String[]{"PhysAddress","MACAddress","MacAddress","MAC","Mac",
                "X_ZYXEL_MACAddress","AssociatedDeviceMACAddress","StationMAC","ClientMAC"}) {
            String m = h.optString(n,"").trim().toUpperCase(java.util.Locale.US);
            if (m.matches("([0-9A-F]{2}[:-]){5}[0-9A-F]{2}")) return m.replace('-',':');
        }
        return "";
    }
    static void collectObjects(Object v, List<JSONObject> out, int depth) {
        if (depth > 6 || v == null) return;
        if (v instanceof JSONObject) {
            JSONObject o = (JSONObject) v; out.add(o);
            Iterator<String> it = o.keys();
            while (it.hasNext()) collectObjects(o.opt(it.next()), out, depth+1);
        } else if (v instanceof JSONArray) {
            JSONArray a = (JSONArray) v;
            for (int i=0;i<a.length();i++) collectObjects(a.opt(i), out, depth+1);
        }
    }
    static String keysOf(List<JSONObject> objs) {
        Set<String> keys = new LinkedHashSet<>();
        for (JSONObject o : objs) { Iterator<String> it=o.keys();
            while (it.hasNext()) keys.add(it.next()); }
        return keys.toString();
    }
    void applyCounters(Device d, JSONObject h) {
        long sent = longField(h, SENT_FIELDS), recv = longField(h, RECV_FIELDS);
        if (sent >= 0) d.bytesSent = sent;
        if (recv >= 0) d.bytesReceived = recv;
    }

    public List<Device> devices() throws Exception {
        StringBuilder diag = new StringBuilder();
        JSONObject res = dalGet("lanhosts");
        List<JSONObject> all = new ArrayList<>(); collectObjects(res, all, 0);
        diag.append("oid=lanhosts result=").append(res.optString("result","?"))
            .append(" keys=").append(keysOf(all)).append("\n");
        Map<String,Device> byMac = new LinkedHashMap<>();
        for (JSONObject h : all) {
            String mac = macOf(h); if (mac.isEmpty()) continue;
            Device d = byMac.get(mac);
            if (d == null) { d = new Device(); d.mac = mac; byMac.put(mac, d); }
            if (d.ip.isEmpty()) d.ip = h.optString("IPAddress", h.optString("IP", ""));
            if (d.name.isEmpty()) d.name = h.optString("DeviceName", h.optString("HostName",
                    h.optString("Name","")));
            if (d.type.isEmpty()) d.type = h.optString("X_ZYXEL_ConnectionType",
                    h.optString("ConnectionType", h.optString("InterfaceType","")));
            if (d.ssid.isEmpty()) d.ssid = h.optString("WiFiname", h.optString("SSID",""));
            String[] act = {"Active","X_ZYXEL_Active","IsActive","Connected","Online","Status","ConnectionStatus"};
            if (hasBoolField(h, act)) d.active = boolField(h, act);
            else if (!d.ip.isEmpty()) d.active = true; // listed host with an IP
            applyCounters(d, h);
        }
        // Extra DAL objects that may carry per-host / WLAN-station counters.
        boolean missing = false;
        for (Device d : byMac.values()) if (d.bytesSent < 0 && d.bytesReceived < 0) missing = true;
        String[] extraOids = {"LanHostInfo","Device.Hosts.Host","wlan_station_status",
            "Device.WiFi.AccessPoint.AssociatedDevice","dhcp_client"};
        if (missing) for (String oid : extraOids) {
            try {
                JSONObject r = dalGet(oid);
                List<JSONObject> objs = new ArrayList<>(); collectObjects(r, objs, 0);
                diag.append("oid=").append(oid).append(" result=")
                    .append(r.optString("result","?")).append(" keys=")
                    .append(keysOf(objs)).append("\n");
                for (JSONObject h : objs) {
                    String mac = macOf(h); Device d = byMac.get(mac);
                    if (d != null) { applyCounters(d, h);
                        if (hasBoolField(h,"Active","Connected","Online"))
                            d.active = boolField(h,"Active","Connected","Online"); }
                }
            } catch (Exception e) {
                diag.append("oid=").append(oid).append(" error=")
                    .append(e.getClass().getSimpleName()).append("\n");
            }
            boolean still = false;
            for (Device d : byMac.values()) if (d.bytesSent < 0 && d.bytesReceived < 0) still = true;
            if (!still) break;
        }
        // Total WAN usage fallback (interface counters).
        wanSent = -1; wanReceived = -1;
        for (String oid : new String[]{"InterfaceStats","WANInfo"}) {
            try {
                JSONObject r = dalGet(oid);
                List<JSONObject> objs = new ArrayList<>(); collectObjects(r, objs, 0);
                diag.append("oid=").append(oid).append(" result=")
                    .append(r.optString("result","?")).append(" keys=")
                    .append(keysOf(objs)).append("\n");
                for (JSONObject h : objs) {
                    String nm = (h.optString("Name","")+" "+h.optString("Interface","")+" "
                        +h.optString("X_ZYXEL_InterfaceName","")).toLowerCase(java.util.Locale.US);
                    long sent = longField(h, SENT_FIELDS), recv = longField(h, RECV_FIELDS);
                    if (sent < 0 && recv < 0) continue;
                    boolean wan = nm.contains("wan")||nm.contains("ppp")||nm.contains("dsl")
                            ||nm.contains("br_wan")||nm.contains("internet");
                    if (wan || wanSent < 0) { if (sent>=0) wanSent=sent; if (recv>=0) wanReceived=recv; }
                    if (wan) break;
                }
                if (wanSent >= 0 || wanReceived >= 0) break;
            } catch (Exception e) {
                diag.append("oid=").append(oid).append(" error=")
                    .append(e.getClass().getSimpleName()).append("\n");
            }
        }
        diagKeys = diag.toString();
        List<Device> out = new ArrayList<>(byMac.values());
        for (Device d : out) if (d.name.isEmpty()) d.name = "جهاز غير معروف";
        return out;
    }

    public JSONObject status() throws Exception {
        JSONObject res = dalGet("status");
        JSONArray o = res.optJSONArray("Object");
        return (o != null && o.length() > 0) ? o.optJSONObject(0) : new JSONObject();
    }

    public List<BlockRule> blockRules() throws Exception {
        JSONObject res = dalGet("firewall_acl");
        List<BlockRule> out = new ArrayList<>();
        JSONArray objects = res.optJSONArray("Object");
        if (objects == null) return out;
        for (int i = 0; i < objects.length(); i++) {
            JSONObject r = objects.optJSONObject(i);
            if (r == null) continue;
            BlockRule b = new BlockRule();
            b.name = r.optString("Name", "");
            b.mac = r.optString("MACAddress", "").toUpperCase();
            b.index = r.optInt("Index", -1);
            b.enabled = r.optBoolean("Enable", false);
            out.add(b);
        }
        return out;
    }

    private int nextOrder() throws Exception {
        JSONObject res = dalGet("firewall_acl");
        int max = 0;
        JSONArray objects = res.optJSONArray("Object");
        if (objects != null) {
            for (int i = 0; i < objects.length(); i++) {
                JSONObject r = objects.optJSONObject(i);
                if (r != null) max = Math.max(max, r.optInt("Order", 0));
            }
        }
        return max + 1;
    }

    /** Block = firewall ACL: LAN_TO_WAN, Drop, matched by device MAC. LAN stays reachable. */
    public void block(Device d) throws Exception {
        for (BlockRule r : blockRules())
            if (r.enabled && r.mac.equalsIgnoreCase(d.mac)
                    && (r.name.startsWith("RouterBlock-") || r.name.startsWith("AbdoBlock-"))) return;
        JSONObject p = new JSONObject();
        p.put("Enable", true);
        p.put("Name", "RouterBlock-" + d.mac.replace(":", ""));
        p.put("Interface", "ALL");
        p.put("Order", nextOrder());
        p.put("Target", "Drop");
        p.put("IPVersion", "IPv4");
        p.put("SourceIP", "");
        p.put("SourceMask", "32");
        p.put("MACAddress", d.mac.toUpperCase());
        p.put("DestIP", "");
        p.put("DestMask", "32");
        p.put("X_ZYXEL_ServiceIndex", 0);
        p.put("Direction", "LAN_TO_WAN");
        p.put("X_ZYXEL_ScheduleRule", "");
        p.put("Protocol", "ALL");
        p.put("SourcePort", -1);
        p.put("SourcePortRangeMax", -1);
        p.put("DestPort", -1);
        p.put("DestPortRangeMax", -1);
        p.put("IPv6header", "");
        p.put("IPv6headertypes", "");
        dalWrite("POST", "firewall_acl", null, p);
    }

    public void unblock(BlockRule r) throws Exception {
        if (r.index < 0) throw new Exception("القاعدة بلا معرّف. حدّث القائمة.");
        dalWrite("DELETE", "firewall_acl", r.index, new JSONObject());
    }

    // ---------- per-device QoS rate limit (discovery-driven) ----------
    // Manual (VMG3625-T50B ch.11): a QoS Queue has a Rate Limit in Kbps and a
    // Classifier can match source/destination MAC and send traffic To Queue.
    // DAL object/field names are not published, so we discover them read-only
    // from the router itself, clone the router's own object shape, change only
    // name/rate/MAC/queue-link fields we recognize, then verify by re-reading.
    // If the shape is not recognizable we write nothing.
    static final String[] QOS_OIDS = {"qos_queue", "qos_classification", "qos_classifier",
            "qos_general", "qos", "qos_shaper", "qos_policer", "bandwidth_management"};

    public static class QosInfo {
        public String queueOid, classOid, generalOid, diagnostic = "";
        public JSONArray queues, classes;
    }

    private JSONArray objectsOf(JSONObject res) {
        JSONArray o = res.optJSONArray("Object");
        if (o == null) return null;
        if (o.length() == 1) {
            JSONObject w = o.optJSONObject(0);
            if (w != null) {
                java.util.Iterator<String> it = w.keys();
                while (it.hasNext()) {
                    JSONArray inner = w.optJSONArray(it.next());
                    if (inner != null && inner.length() > 0
                            && inner.optJSONObject(0) != null) return inner;
                }
            }
        }
        return o;
    }
    private static boolean hasKeyLike(JSONObject o, String... needles) {
        java.util.Iterator<String> it = o.keys();
        while (it.hasNext()) {
            String k = it.next().toLowerCase();
            for (String n : needles) if (k.contains(n)) return true;
        }
        return false;
    }
    private static String keyLike(JSONObject o, String... needles) {
        java.util.Iterator<String> it = o.keys();
        while (it.hasNext()) {
            String k = it.next(); String lk = k.toLowerCase();
            for (String n : needles) if (lk.contains(n)) return k;
        }
        return null;
    }

    public QosInfo probeQosDetailed() {
        QosInfo info = new QosInfo();
        StringBuilder diag = new StringBuilder();
        for (String oid : QOS_OIDS) {
            try {
                JSONObject res = dalGet(oid);
                if (!"ZCFG_SUCCESS".equals(res.optString("result"))) continue;
                JSONArray objs = objectsOf(res);
                if (objs == null || objs.length() == 0) continue;
                JSONObject first = objs.optJSONObject(0);
                if (first == null) continue;
                diag.append(oid).append(": ");
                java.util.Iterator<String> it = first.keys();
                while (it.hasNext()) diag.append(it.next()).append(",");
                diag.append("\n");
                boolean isQueue = hasKeyLike(first, "ratelimit", "rate_limit", "shapingrate")
                        && hasKeyLike(first, "priority", "weight", "queue");
                boolean isClass = hasKeyLike(first, "mac")
                        && hasKeyLike(first, "queue", "class");
                if (isQueue && info.queueOid == null) { info.queueOid = oid; info.queues = objs; }
                else if (isClass && info.classOid == null) { info.classOid = oid; info.classes = objs; }
                else if (oid.contains("general") || oid.equals("qos")) info.generalOid = oid;
            } catch (Exception ignored) {}
        }
        info.diagnostic = diag.toString();
        return info;
    }

    public String probeQos() {
        QosInfo i = probeQosDetailed();
        if (i.queueOid != null && i.classOid != null)
            return i.queueOid + " + " + i.classOid;
        return i.queueOid != null ? i.queueOid : i.classOid;
    }

    private void deleteByName(String oid, JSONArray objs, String prefix) {
        if (objs == null) return;
        for (int i = objs.length() - 1; i >= 0; i--) {
            JSONObject o = objs.optJSONObject(i);
            if (o == null) continue;
            String nameKey = keyLike(o, "name");
            String name = nameKey != null ? o.optString(nameKey, "") : "";
            int idx = o.optInt("Index", -1);
            if (name.startsWith(prefix) && idx >= 0) {
                try { dalWrite("DELETE", oid, idx, new JSONObject()); }
                catch (Exception ignored) {}
            }
        }
    }

    private JSONObject cloneWith(JSONObject template, String name) throws Exception {
        JSONObject o = new JSONObject(template.toString());
        o.remove("Index");
        String nameKey = keyLike(o, "name");
        if (nameKey != null) o.put(nameKey, name);
        String enKey = keyLike(o, "enable", "active");
        if (enKey != null) o.put(enKey, true);
        return o;
    }

    /**
     * Limit one device. downMbps/upMbps 0 = remove that direction's limit.
     * Download = queue on LAN side + classifier matching destination MAC;
     * upload = queue on WAN side + classifier matching source MAC.
     * Throws with a plain reason and writes nothing if QoS shape is unknown.
     */
    public void setDeviceLimit(Device d, int downMbps, int upMbps) throws Exception {
        QosInfo info = probeQosDetailed();
        if (info.queueOid == null || info.classOid == null)
            throw new Exception("لا يدعم هذا الراوتر كتابة قواعد تحديد السرعة.");
        String suffix = d.mac.replace(":", "");
        // Replace this device's previous entries, including legacy names.
        deleteByName(info.classOid, info.classes, "RouterC-" + suffix);
        deleteByName(info.classOid, info.classes, "RouterC-" + suffix);
        deleteByName(info.queueOid, info.queues, "RouterQ-" + suffix);
        deleteByName(info.queueOid, info.queues, "RouterQ-" + suffix);
        if (downMbps <= 0 && upMbps <= 0) return;

        JSONObject qTemplate = info.queues.optJSONObject(0);
        JSONObject cTemplate = info.classes.optJSONObject(0);
        String rateKey = keyLike(qTemplate, "ratelimit", "rate_limit", "shapingrate");
        if (rateKey == null) throw new Exception("لا يتضمن إعداد السرعة حقلًا معروفًا للحد.");
        String[][] dirs = {{"D", String.valueOf(downMbps), "LAN", "dest"},
                           {"U", String.valueOf(upMbps), "WAN", "source"}};
        for (String[] dir : dirs) {
            int mbps = Integer.parseInt(dir[1]);
            if (mbps <= 0) continue;
            String qName = "RouterQ-" + suffix + "-" + dir[0];
            JSONObject q = cloneWith(qTemplate, qName);
            q.put(rateKey, mbps * 1000); // Kbps per manual
            String ifKey = keyLike(q, "interface");
            if (ifKey != null && q.optString(ifKey, "").length() > 0
                    && !q.optString(ifKey).toUpperCase().contains(dir[2])) {
                // keep router's own interface naming; only swap LAN<->WAN token
                q.put(ifKey, q.optString(ifKey).replaceAll("(?i)LAN|WAN", dir[2]));
            }
            String priKey = keyLike(q, "priority");
            if (priKey != null) q.put(priKey, 8);
            dalWrite("POST", info.queueOid, null, q);

            // find created queue index/name for classifier link
            QosInfo after = probeQosDetailed();
            JSONObject created = null;
            if (after.queues != null) for (int i = 0; i < after.queues.length(); i++) {
                JSONObject o = after.queues.optJSONObject(i);
                String nk = o != null ? keyLike(o, "name") : null;
                if (nk != null && qName.equals(o.optString(nk))) created = o;
            }
            if (created == null) throw new Exception("لم تُحفظ قاعدة السرعة على الراوتر.");

            JSONObject c = cloneWith(cTemplate, "RouterC-" + suffix + "-" + dir[0]);
            String macKey = null;
            java.util.Iterator<String> it = c.keys();
            while (it.hasNext()) {
                String k = it.next(), lk = k.toLowerCase();
                if (lk.contains("mac") && lk.contains(dir[3])) { macKey = k; break; }
                if (lk.contains("mac") && macKey == null) macKey = k;
            }
            if (macKey == null) throw new Exception("لا يتضمن المصنّف حقلًا معروفًا لعنوان MAC.");
            c.put(macKey, d.mac.toUpperCase());
            String maskKey = keyLike(c, "macmask", "mac_mask");
            if (maskKey != null) c.put(maskKey, "FF:FF:FF:FF:FF:FF");
            String ipKey = keyLike(c, dir[3] + "ip", dir[3] + "_ip",
                    dir[3].equals("dest") ? "destinationip" : "sourceip");
            if (ipKey != null && !d.ip.isEmpty()) c.put(ipKey, d.ip);
            String qKey = keyLike(c, "toqueue", "queueindex", "queue_index", "queue");
            if (qKey != null) {
                Object cur = c.opt(qKey);
                if (cur instanceof Number) c.put(qKey, created.optInt("Index", 0));
                else c.put(qKey, qName);
            }
            String ordKey = keyLike(c, "order");
            if (ordKey != null) c.put(ordKey, 1);
            dalWrite("POST", info.classOid, null, c);
        }
        // verify our classifiers exist
        QosInfo verify = probeQosDetailed();
        boolean ok = false;
        if (verify.classes != null) for (int i = 0; i < verify.classes.length(); i++) {
            JSONObject o = verify.classes.optJSONObject(i);
            String nk = o != null ? keyLike(o, "name") : null;
            if (nk != null && o.optString(nk).startsWith("RouterC-" + suffix)) ok = true;
        }
        if (!ok) throw new Exception("لم تظهر القاعدة بعد الحفظ. رفضها الراوتر.");
    }

    // ---------- PPPoE / WAN interface (discovery-driven, like QoS) ----------
    // DAL oid/field names are not published. We probe candidate oids read-only,
    // find the object carrying a PPP username, clone its exact shape, change
    // only recognized fields, PUT it back, then verify by re-reading.
    // Nothing is written if the shape is not recognized.
    static final String[] WAN_OIDS = {"broadband","wan_interface","wan","Broadband",
        "ethwan","dsl_wan","wan_config","internet","ppp","pppoe","wan_setting"};
    public static class PppoeInfo {
        public String oid="", name="", user="", pass="", encap="", diagnostic="";
        public int index=-1, vlan=-1, mtu=-1, vpi=-1, vci=-1;
        JSONObject raw; String userKey, passKey, vlanKey, mtuKey, vpiKey, vciKey, encapKey;
    }
    private static String keyExact(JSONObject o, String... names) {
        for (String n : names) if (o.has(n)) return n; return null;
    }
    public List<PppoeInfo> pppoeInterfaces() {
        List<PppoeInfo> out = new ArrayList<>();
        StringBuilder diag = new StringBuilder();
        for (String oid : WAN_OIDS) {
            try {
                JSONObject res = dalGet(oid);
                if (!"ZCFG_SUCCESS".equals(res.optString("result"))) continue;
                JSONArray objs = objectsOf(res);
                if (objs == null) continue;
                for (int i = 0; i < objs.length(); i++) {
                    JSONObject o = objs.optJSONObject(i); if (o == null) continue;
                    String uk = keyExact(o,"PPPUsername","PPPUserName","Username","UserName",
                            "X_ZYXEL_PPPUsername","PPPoEUsername","AccountName");
                    if (uk == null) continue;
                    PppoeInfo in = new PppoeInfo();
                    in.oid = oid; in.raw = o; in.userKey = uk;
                    in.index = o.optInt("Index", i);
                    in.name = o.optString("Name", o.optString("X_ZYXEL_InterfaceName","WAN"));
                    in.user = o.optString(uk, "");
                    in.passKey = keyExact(o,"PPPPassword","Password","PPPoEPassword","X_ZYXEL_PPPPassword");
                    in.pass = in.passKey != null ? o.optString(in.passKey,"") : "";
                    in.encapKey = keyExact(o,"Encapsulation","X_ZYXEL_Encapsulation","ConnectionType");
                    in.encap = in.encapKey != null ? o.optString(in.encapKey,"") : "";
                    in.vlanKey = keyExact(o,"VLANID","VlanId","VLAN","X_ZYXEL_VLANID","8021pVLANID");
                    in.mtuKey = keyExact(o,"MTU","MaxMTUSize","X_ZYXEL_MTU");
                    in.vpiKey = keyExact(o,"VPI","X_ZYXEL_VPI");
                    in.vciKey = keyExact(o,"VCI","X_ZYXEL_VCI");
                    if (in.vlanKey != null) in.vlan = o.optInt(in.vlanKey,-1);
                    if (in.mtuKey != null) in.mtu = o.optInt(in.mtuKey,-1);
                    if (in.vpiKey != null) in.vpi = o.optInt(in.vpiKey,-1);
                    if (in.vciKey != null) in.vci = o.optInt(in.vciKey,-1);
                    diag.append(oid).append(": ").append(keysOf(java.util.Collections.singletonList(o))).append("\n");
                    in.diagnostic = diag.toString();
                    out.add(in);
                }
                if (!out.isEmpty()) break;
            } catch (Exception ignored) {}
        }
        return out;
    }
    /** Write PPPoE settings; empty pass = keep current. Verifies username by re-read. */
    public void updatePppoe(PppoeInfo in, String user, String pass,
                            int vlan, int mtu, int vpi, int vci) throws Exception {
        if (in.raw == null || in.userKey == null)
            throw new Exception("لم يتم التعرف على إعدادات PPPoE في هذا الراوتر.");
        JSONObject o = new JSONObject(in.raw.toString());
        o.put(in.userKey, user);
        if (pass != null && !pass.isEmpty()) {
            if (in.passKey == null) throw new Exception("لا يوجد حقل معروف لكلمة مرور PPPoE.");
            o.put(in.passKey, pass);
        }
        if (in.encapKey != null && !in.encap.toUpperCase().contains("PPPOE"))
            o.put(in.encapKey, "PPPoE");
        if (vlan >= 0 && in.vlanKey != null) o.put(in.vlanKey, vlan);
        if (mtu > 0 && in.mtuKey != null) o.put(in.mtuKey, mtu);
        if (vpi >= 0 && in.vpiKey != null) o.put(in.vpiKey, vpi);
        if (vci >= 0 && in.vciKey != null) o.put(in.vciKey, vci);
        dalWrite("PUT", in.oid, in.index, o);
        for (PppoeInfo chk : pppoeInterfaces())
            if (chk.oid.equals(in.oid) && chk.index == in.index) {
                if (!user.equals(chk.user))
                    throw new Exception("لم تُحفظ الإعدادات كما أُدخلت. تحقق من صفحة الراوتر.");
                return;
            }
        throw new Exception("تعذر التحقق من الحفظ. تحقق من صفحة الراوتر.");
    }
}
