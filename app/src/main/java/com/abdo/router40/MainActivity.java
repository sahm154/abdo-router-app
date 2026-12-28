package com.abdo.router40;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.text.Editable;
import android.text.TextWatcher;
import android.util.Base64;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.inputmethod.InputMethodManager;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.SeekBar;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Router — local network router control. */
public class MainActivity extends Activity {
    static final int BG = 0xFF000000, CARD = 0xFF101010, ELEV = 0xFF161616,
            INPUT = 0xFF1A1A1A, TEXT = 0xFFFFFFFF, MUTED = 0xFFA8A8A8,
            MINT = 0xFF2FBF9B, RED = 0xFFE5484D, LINE = 0xFF262626, GOLD = 0xFFE3B341;

    private final ExecutorService io = Executors.newSingleThreadExecutor();
    private final Handler ui = new Handler(Looper.getMainLooper());
    private SharedPreferences prefs;
    private ZyxelClient client;
    private List<ZyxelClient.Device> devices = new ArrayList<>();
    private List<ZyxelClient.BlockRule> rules = new ArrayList<>();
    private final Map<String, Long> sessionBase = new HashMap<>();
    private String routerInfo = "", lastUpdate = "", query = "", sessionPassword = "";
    private int tab = 0, sortMode = 0; // sort: 0 active/name, 1 usage
    private boolean connected = false, refreshing = false, inShell = false;
    private int generation = 0;
    private String loadError = "";
    static final String VERSION = "4.0";
    private final StringBuilder diag = new StringBuilder();
    void log(String step) {
        String line = new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date())
                + " " + step;
        synchronized (diag) { diag.append(line).append("\n"); }
    }
    String diagText() {
        synchronized (diag) {
            return "Router v" + VERSION + "\nHost: " + prefs.getString("host", "")
                    + "\nUser: " + prefs.getString("user", "")
                    + "\nHTTPS: " + prefs.getBoolean("https", false)
                    + "\n" + diag + (client != null ? "\n-- DAL keys (no values) --\n" + client.diagKeys : "");
        }
    }
    private LinearLayout content, tabBar;
    private TextView statusLine;

    private final Runnable autoTick = new Runnable() {
        @Override public void run() {
            if (prefs.getBoolean("auto_refresh", true) && connected) reload(true);
            ui.postDelayed(this, 30_000);
        }
    };

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        prefs = getSharedPreferences("router", MODE_PRIVATE);
        if (prefs.getInt("app_version_code", 0) < 11) {
            // v2.6: drop stale shell state from older builds (title/status),
            // keep host/user/remembered password.
            prefs.edit().remove("router_title").putInt("app_version_code", 11).apply();
        }
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED)
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 7);
        showLogin(); // first screen always: choose any router
        ui.postDelayed(autoTick, 30_000);
    }
    @Override protected void onDestroy() { ui.removeCallbacks(autoTick); super.onDestroy(); }
    @Override public void onBackPressed() {
        if (inShell) { connected = false; showLogin(); }
        else super.onBackPressed();
    }
    void hideKeyboard() {
        InputMethodManager imm = (InputMethodManager) getSystemService(INPUT_METHOD_SERVICE);
        if (imm != null && getCurrentFocus() != null)
            imm.hideSoftInputFromWindow(getCurrentFocus().getWindowToken(), 0);
    }

    // ---------- small UI helpers (quiet chrome, one mint accent) ----------
    LinearLayout col() { LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setLayoutDirection(View.LAYOUT_DIRECTION_RTL); return l; }
    LinearLayout row() { LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.HORIZONTAL);
        l.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        l.setGravity(Gravity.CENTER_VERTICAL); return l; }
    int dp(int v) { return (int) (v * getResources().getDisplayMetrics().density); }
    GradientDrawable round(int color, int radius) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(color); g.setCornerRadius(dp(radius));
        g.setStroke(dp(1), LINE); return g; }
    TextView tv(String s, int size, int color, boolean bold) {
        TextView t = new TextView(this); t.setText(s); t.setTextSize(size);
        t.setTextColor(color); if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        t.setTextAlignment(View.TEXT_ALIGNMENT_VIEW_START);
        t.setGravity(Gravity.CENTER_VERTICAL | Gravity.START);
        t.setIncludeFontPadding(true);
        t.setLineSpacing(0, 1.35f); return t; }
    TextView center(String s, int size, int color, boolean bold) {
        TextView t = tv(s, size, color, bold);
        t.setGravity(Gravity.CENTER); t.setTextAlignment(View.TEXT_ALIGNMENT_CENTER);
        return t; }
    LinearLayout.LayoutParams weight(float w) {
        return new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, w); }
    View spacer() { View v = new View(this); v.setLayoutParams(weight(1)); return v; }
    LinearLayout stat(String value, String label) {
        LinearLayout c = col(); c.setGravity(Gravity.CENTER);
        c.setLayoutParams(weight(1));
        c.addView(center(value, 20, TEXT, true));
        c.addView(center(label, 12, MUTED, false)); return c; }
    Button btn(String s, int bg, int fg) {
        Button b = new Button(this); b.setText(s); b.setTextColor(fg);
        b.setTextSize(14); b.setAllCaps(false); b.setBackground(round(bg, 14));
        b.setGravity(Gravity.CENTER); b.setIncludeFontPadding(true);
        b.setMinHeight(dp(48)); b.setMinWidth(0); b.setMinimumWidth(0);
        b.setPadding(dp(12), dp(10), dp(12), dp(10));
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, dp(48));
        p.setMargins(dp(3), dp(4), dp(3), dp(4)); b.setLayoutParams(p); return b; }
    EditText input(String hint, String value, boolean password) {
        EditText e = new EditText(this); e.setHint(hint); e.setText(value);
        e.setTextColor(TEXT); e.setHintTextColor(MUTED);
        e.setBackground(round(INPUT, 12));
        e.setPadding(dp(16), dp(14), dp(16), dp(14)); e.setTextSize(15);
        e.setGravity(Gravity.CENTER_VERTICAL | Gravity.START);
        e.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        // No autocapitalize/autocorrect: keyboards turning "admin" into
        // "Admin" made correct credentials fail intermittently.
        e.setInputType(password ? 0x81 : 0x80001);
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        p.setMargins(0, dp(6), 0, dp(6)); e.setLayoutParams(p); return e; }
    LinearLayout card() { LinearLayout c = col(); c.setBackground(round(CARD, 16));
        c.setPadding(dp(16), dp(16), dp(16), dp(16));
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        p.setMargins(dp(16), dp(5), dp(16), dp(5)); c.setLayoutParams(p); return c; }
    TextView chip(String s, int bg, int fg) {
        TextView t = center(s, 12, fg, true); t.setBackground(round(bg, 20));
        t.setPadding(dp(12), dp(6), dp(12), dp(6)); t.setMinHeight(dp(32));
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        p.setMargins(dp(3), 0, dp(3), 0); t.setLayoutParams(p); return t; }
    void toast(String s) { Toast.makeText(this, s, Toast.LENGTH_LONG).show(); }
    void setStatus(String s) { if (statusLine != null) statusLine.setText(s); }

    static String fmtBytes(long n) {
        if (n < 0) return "غير متاح";
        if (n < 1024) return n + " بايت";
        if (n < 1024L * 1024) return String.format(Locale.US, "%.1f KB", n / 1024.0);
        if (n < 1024L * 1024 * 1024) return String.format(Locale.US, "%.1f MB", n / 1048576.0);
        return String.format(Locale.US, "%.2f GB", n / 1073741824.0);
    }
    static long total(ZyxelClient.Device d) {
        if (d.bytesSent < 0 || d.bytesReceived < 0) return -1;
        return d.bytesSent + d.bytesReceived; }
    String displayName(ZyxelClient.Device d) {
        String custom = prefs.getString("name_" + d.mac.toUpperCase(Locale.US), "");
        return custom.isEmpty() ? d.name : custom; }
    long sessionUse(ZyxelClient.Device d) {
        long t = total(d); Long base = sessionBase.get(d.mac);
        if (t < 0 || base == null) return -1;
        return Math.max(0, t - base); }
    String friendly(Exception e) {
        if (e instanceof ZyxelClient.LoginException) return e.getMessage();
        String m = e.getMessage() == null ? "" : e.getMessage().toLowerCase(Locale.US);
        if (m.contains("timeout") || m.contains("timed out"))
            return "لم يستجب الراوتر. تأكد من الاتصال بالشبكة نفسها ثم حاول مرة أخرى.";
        if (m.contains("401") || m.contains("403"))
            return "اسم المستخدم أو كلمة المرور غير صحيحة.";
        if (m.contains("unreachable") || m.contains("refused") || m.contains("connect"))
            return "تعذر الوصول إلى الراوتر. تحقق من العنوان والشبكة.";
        return "حدث خطأ: " + e.getMessage(); }

    // ---------- encrypted password (AndroidKeyStore) ----------
    private SecretKey storeKey() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore"); ks.load(null);
        if (!ks.containsAlias("abdo_router")) {
            KeyGenerator g = KeyGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            g.init(new KeyGenParameterSpec.Builder("abdo_router",
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());
            g.generateKey(); }
        return ((KeyStore.SecretKeyEntry) ks.getEntry("abdo_router", null)).getSecretKey(); }
    void savePassword(String pass) {
        try { Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, storeKey());
            prefs.edit().putString("pw_iv", Base64.encodeToString(c.getIV(), Base64.NO_WRAP))
                .putString("pw_ct", Base64.encodeToString(
                    c.doFinal(pass.getBytes(StandardCharsets.UTF_8)), Base64.NO_WRAP)).apply();
        } catch (Exception e) { toast("تعذر حفظ كلمة المرور"); } }
    String loadPassword() {
        try { String iv = prefs.getString("pw_iv", ""), ct = prefs.getString("pw_ct", "");
            if (iv.isEmpty() || ct.isEmpty()) return "";
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, storeKey(),
                    new GCMParameterSpec(128, Base64.decode(iv, Base64.DEFAULT)));
            return new String(c.doFinal(Base64.decode(ct, Base64.DEFAULT)),
                    StandardCharsets.UTF_8);
        } catch (Exception e) { return ""; } }

    // ---------- login / connect ----------
    void showLogin() {
        inShell = false; refreshing = false; generation++;
        setContentView(R.layout.activity_login);
        EditText host = findViewById(R.id.host);
        EditText user = findViewById(R.id.user);
        EditText pass = findViewById(R.id.pass);
        CheckBox https = findViewById(R.id.https);
        CheckBox remember = findViewById(R.id.remember);
        host.setText(prefs.getString("host", "192.168.1.1"));
        user.setText(prefs.getString("user", "admin"));
        pass.setText(loadPassword());
        https.setChecked(prefs.getBoolean("https", false));
        remember.setChecked(prefs.getBoolean("remember", true));
        Button go = findViewById(R.id.go);
        go.setOnClickListener(v -> {
            String h = host.getText().toString().trim();
            String u = user.getText().toString().trim();
            if (h.isEmpty() || u.isEmpty() || pass.getText().toString().isEmpty()) {
                toast("أدخل عنوان الراوتر واسم المستخدم وكلمة المرور."); return; }
            if (!h.matches("[A-Za-z0-9._-]+(:[0-9]{1,5})?")) {
                toast("عنوان الراوتر غير صحيح."); return; }
            prefs.edit().putString("host", h).putString("user", u)
                    .putBoolean("https", https.isChecked())
                    .putBoolean("remember", remember.isChecked()).apply();
            sessionPassword = pass.getText().toString();
            connectAndShow(); });
    }

    void connectAndShow() {
        if (refreshing) return; refreshing = true; loadError = "";
        synchronized (diag) { diag.setLength(0); }
        log("connect start");
        hideKeyboard();
        final int gen = ++generation;
        connected = false; loadCachedDevices();
        buildShell(); render(); // instant shell + cached devices/skeleton
        setStatus("جارٍ الاتصال…");
        // Watchdog: never leave a blank shell. Sequential DAL calls on a slow
        // router must surface an error with retry/logout, not hang forever.
        ui.postDelayed(() -> {
            if (gen == generation && refreshing) {
                refreshing = false; connected = false;
                log("watchdog timeout");
                loadError = "لم يستجب الراوتر في الوقت المحدد. تأكد أن الهاتف على شبكة الراوتر نفسها ثم حاول مرة أخرى.";
                buildShell(); renderError(loadError);
            }
        }, 20_000);
        io.execute(() -> {
            try {
                client = new ZyxelClient(prefs.getString("host", "192.168.1.1"),
                        prefs.getBoolean("https", false));
                log("login request");
                client.login(prefs.getString("user", "admin"), sessionPassword.isEmpty() ? loadPassword() : sessionPassword);
                log("login ok");
                if (prefs.getBoolean("remember", true) && !sessionPassword.isEmpty())
                    savePassword(sessionPassword);
                else if (!prefs.getBoolean("remember", true))
                    prefs.edit().remove("pw_iv").remove("pw_ct").apply();
                sessionBase.clear();
                if (gen != generation) return;
                connected = true; UsageService.manualSessionActive = true;
                // UI opens immediately after auth; data loads in background.
                runOnUiThread(() -> { buildShell(); render(); setStatus("متصل • جارٍ التحديث…"); });
                try {
                    refreshDevices();
                    log("devices ok=" + devices.size());
                    if (gen != generation) return;
                    refreshing = false;
                    runOnUiThread(() -> { buildShell(); render(); });
                    refreshSecondary(); // firewall/status after UI, never blocks it
                    if (gen == generation) runOnUiThread(() -> { buildShell(); render(); });
                } catch (Exception e) {
                    log("data failed: " + e.getClass().getSimpleName() + ": " + e.getMessage());
                    if (gen != generation) return;
                    refreshing = false; loadError = friendly(e);
                    runOnUiThread(() -> { buildShell(); renderError(loadError); });
                }
            } catch (Exception e) {
                log("connect failed: " + e.getClass().getSimpleName() + ": " + e.getMessage());
                if (gen != generation) return;
                connected = false; refreshing = false; client = null; loadError = friendly(e);
                runOnUiThread(() -> { buildShell(); renderError(loadError); });
            } });
    }

    void renderLoading(String msg) {
        if (content == null) return;
        content.removeAllViews();
        LinearLayout c = card(); c.setGravity(Gravity.CENTER);
        ProgressBar pb = new ProgressBar(this);
        pb.setIndeterminate(true);
        LinearLayout.LayoutParams pp = new LinearLayout.LayoutParams(dp(48), dp(48));
        pp.gravity = Gravity.CENTER; pp.setMargins(0, dp(18), 0, dp(12));
        pb.setLayoutParams(pp); c.addView(pb);
        c.addView(center(msg, 15, TEXT, true));
        TextView hint = center("قد يستغرق ذلك بضع ثوانٍ.", 13, MUTED, false);
        hint.setPadding(0, dp(6), 0, dp(10)); c.addView(hint);
        c.addView(retryLogoutRow());
        content.addView(c);
    }

    void renderError(String msg) {
        if (content == null) return;
        content.removeAllViews();
        LinearLayout c = card();
        c.addView(center("تعذر تحميل البيانات", 17, TEXT, true));
        TextView m = center(msg, 14, MUTED, false);
        m.setPadding(0, dp(10), 0, dp(14)); c.addView(m);
        c.addView(retryLogoutRow());
        Button copy = btn("نسخ سجل التشخيص", ELEV, TEXT);
        copy.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(48)));
        copy.setOnClickListener(v -> {
            ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("Router diagnostic", diagText()));
            toast("تم نسخ سجل التشخيص");
        });
        c.addView(copy);
        Button share = btn("مشاركة سجل التشخيص", ELEV, TEXT);
        share.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(48)));
        share.setOnClickListener(v -> startActivity(Intent.createChooser(
                new Intent(Intent.ACTION_SEND).setType("text/plain")
                        .putExtra(Intent.EXTRA_TEXT, diagText()), "مشاركة سجل التشخيص")));
        c.addView(share);
        content.addView(c);
        setStatus("غير متصل");
    }

    LinearLayout retryLogoutRow() {
        LinearLayout row = row();
        Button retry = btn("إعادة المحاولة", MINT, Color.BLACK);
        retry.setLayoutParams(new LinearLayout.LayoutParams(0, dp(50), 1));
        retry.setOnClickListener(v -> { refreshing = false; connectAndShow(); });
        row.addView(retry);
        Button out = btn("تسجيل الخروج", ELEV, TEXT);
        out.setLayoutParams(new LinearLayout.LayoutParams(0, dp(50), 1));
        out.setOnClickListener(v -> { connected = false; UsageService.manualSessionActive = false; sessionPassword = "";
            ZyxelClient old = client; client = null;
            if (old != null) io.execute(old::logout); showLogin(); });
        row.addView(out);
        return row;
    }


    // Last known devices: instant UI after login while fresh data loads.
    void cacheDevices() {
        try { JSONArray a = new JSONArray();
            for (ZyxelClient.Device d : devices) { JSONObject o = new JSONObject();
                o.put("name", d.name); o.put("ip", d.ip); o.put("mac", d.mac);
                o.put("type", d.type); o.put("ssid", d.ssid); o.put("active", d.active);
                o.put("sent", d.bytesSent); o.put("recv", d.bytesReceived);
                a.put(o); }
            prefs.edit().putString("cache_devices_" + prefs.getString("host",""), a.toString()).apply();
        } catch (Exception ignored) {}
    }
    void loadCachedDevices() {
        try { JSONArray a = new JSONArray(prefs.getString("cache_devices_" + prefs.getString("host",""), "[]"));
            List<ZyxelClient.Device> out = new ArrayList<>();
            for (int i = 0; i < a.length(); i++) { JSONObject o = a.optJSONObject(i); if (o == null) continue;
                ZyxelClient.Device d = new ZyxelClient.Device();
                d.name = o.optString("name"); d.ip = o.optString("ip"); d.mac = o.optString("mac");
                d.type = o.optString("type"); d.ssid = o.optString("ssid"); d.active = o.optBoolean("active");
                d.bytesSent = o.optLong("sent", -1); d.bytesReceived = o.optLong("recv", -1);
out.add(d); }
            if (!out.isEmpty()) devices = out;
        } catch (Exception ignored) {}
    }
    void skeleton() {
        for (int i = 0; i < 3; i++) { LinearLayout c = card(); c.setTag("device");
            View a = new View(this); a.setBackground(round(ELEV, 8));
            a.setLayoutParams(new LinearLayout.LayoutParams(dp(140), dp(18))); c.addView(a);
            View b = new View(this); b.setBackground(round(INPUT, 8));
            LinearLayout.LayoutParams bp = new LinearLayout.LayoutParams(dp(220), dp(14));
            bp.setMargins(0, dp(10), 0, dp(6)); b.setLayoutParams(bp); c.addView(b);
            content.addView(c); }
    }
    void refreshData() throws Exception { refreshDevices(); refreshSecondary(); }
    void refreshDevices() throws Exception {
        List<ZyxelClient.Device> fresh = client.devices();
        detectNewDevices(fresh);
        devices = fresh; cacheDevices();
        for (ZyxelClient.Device d : devices) {
            long t = total(d);
            if (t >= 0 && !sessionBase.containsKey(d.mac)) sessionBase.put(d.mac, t);
            if (t >= 0 && t < sessionBase.getOrDefault(d.mac, 0L)) sessionBase.put(d.mac, t);
        }
        if (client != null && (client.wanSent >= 0 || client.wanReceived >= 0)) {
            long wt = (client.wanSent<0?0:client.wanSent)+(client.wanReceived<0?0:client.wanReceived);
            if (!sessionBase.containsKey("WAN")) sessionBase.put("WAN", wt);
            prefs.edit().putLong("wan_session_base", sessionBase.get("WAN")).apply();
        }
        lastUpdate = new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date());
        snapshotUsage();
    }
    void refreshSecondary() {
        try { rules = client.blockRules(); } catch (Exception ignored) { /* keep last known rules */ }
        try {
            JSONObject di = client.status().optJSONObject("DeviceInfo");
            String model = di != null ? di.optString("ModelName", "") : "";
            String fw = di != null ? di.optString("SoftwareVersion", "") : "";
            if (!model.isEmpty()) prefs.edit().putString("router_title", model).apply();
            routerInfo = (model.isEmpty() ? "متصل" : model)
                    + (fw.isEmpty() ? "" : " • " + fw) + " • آخر تحديث " + lastUpdate;
        } catch (Exception e) { routerInfo = "متصل • آخر تحديث " + lastUpdate; }
    }

    void detectNewDevices(List<ZyxelClient.Device> fresh) {
        Set<String> known = new HashSet<>(
                prefs.getStringSet("known_macs", new HashSet<>()));
        boolean first = !prefs.getBoolean("known_init", false);
        List<ZyxelClient.Device> added = new ArrayList<>();
        for (ZyxelClient.Device d : fresh) {
            String mac = d.mac.toUpperCase(Locale.US);
            if (!known.contains(mac)) { known.add(mac); if (!first && d.active) added.add(d); }
        }
        prefs.edit().putStringSet("known_macs", known).putBoolean("known_init", true).apply();
        if (!prefs.getBoolean("notify_new", true)) return;
        for (ZyxelClient.Device d : added) notifyNew(d);
    }
    void notifyNew(ZyxelClient.Device d) {
        NotificationManager nm = (NotificationManager)
                getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return;
        if (Build.VERSION.SDK_INT >= 26)
            nm.createNotificationChannel(new NotificationChannel("new_device",
                    "أجهزة جديدة", NotificationManager.IMPORTANCE_DEFAULT));
        android.app.Notification.Builder b = Build.VERSION.SDK_INT >= 26
                ? new android.app.Notification.Builder(this, "new_device")
                : new android.app.Notification.Builder(this);
        nm.notify(d.mac.hashCode(), b.setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
                .setContentTitle("تم رصد جهاز جديد على الشبكة")
                .setContentText(displayName(d) + " • " + d.ip)
                .setAutoCancel(true).build());
    }

    void snapshotUsage() {
        for (ZyxelClient.Device d : devices)
            UsageLedger.accumulate(prefs, d.mac, d.bytesSent, d.bytesReceived);
        if (client != null && (client.wanSent >= 0 || client.wanReceived >= 0))
            UsageLedger.accumulate(prefs, "WAN", client.wanSent, client.wanReceived);
    }

    // ---------- shell ----------
    void buildShell() {
        inShell = true;
        setContentView(R.layout.activity_main);
        TextView title = findViewById(R.id.title);
        title.setText(prefs.getString("router_title", "Router"));
        TextView chipView = findViewById(R.id.status_chip);
        chipView.setText(connected ? "متصل" : "غير متصل");
        chipView.setBackground(round(connected ? MINT : ELEV, 20));
        chipView.setTextColor(connected ? Color.BLACK : MUTED);
        statusLine = findViewById(R.id.status_line);
        statusLine.setText(routerInfo);
        TextView ver = findViewById(R.id.version_line);
        ver.setText("الإصدار " + VERSION + (refreshing ? " • جارٍ التحميل…" : ""));
        tabBar = findViewById(R.id.tab_bar);
        content = findViewById(R.id.content);
        String[] names = {"الأجهزة", "الاستهلاك", "الحظر", "الإعدادات"};
        for (int i = 0; i < names.length; i++) {
            final int idx = i;
            Button b = btn(names[i], idx == tab ? MINT : ELEV,
                    idx == tab ? Color.BLACK : TEXT);
            b.setTextSize(13);
            LinearLayout.LayoutParams bp = new LinearLayout.LayoutParams(0, dp(46), 1);
            bp.setMargins(dp(3), 0, dp(3), 0); b.setLayoutParams(bp);
            b.setOnClickListener(v -> { tab = idx; buildShell(); render(); });
            tabBar.addView(b);
        }
    }

    boolean isBlocked(ZyxelClient.Device d) {
        for (ZyxelClient.BlockRule r : rules)
            if (r.enabled && r.mac.equalsIgnoreCase(d.mac)
                    && (r.name.startsWith("RouterBlock-") || r.name.startsWith("AbdoBlock-"))) return true;
        return false; }
    ZyxelClient.BlockRule ruleFor(ZyxelClient.Device d) {
        for (ZyxelClient.BlockRule r : rules)
            if (r.mac.equalsIgnoreCase(d.mac) && (r.name.startsWith("RouterBlock-") || r.name.startsWith("AbdoBlock-"))) return r;
        return null; }

    void render() {
        if (content == null) return;
        try {
            content.removeAllViews();
            if (tab == 0) renderDevices();
            else if (tab == 1) renderUsage();
            else if (tab == 2) renderBlocks();
            else renderSettings();
            if (content.getChildCount() == 0) renderError("لا توجد بيانات لعرضها.");
        } catch (Exception e) {
            renderError("حدث خطأ أثناء عرض البيانات. حاول مرة أخرى.");
        }
    }

    List<ZyxelClient.Device> visibleDevices() {
        List<ZyxelClient.Device> out = new ArrayList<>();
        String q = query.trim().toLowerCase(Locale.US);
        for (ZyxelClient.Device d : devices) {
            if (!q.isEmpty() && !(displayName(d) + " " + d.name + " " + d.ip + " " + d.mac)
                    .toLowerCase(Locale.US).contains(q)) continue;
            out.add(d);
        }
        out.sort((a, b) -> {
            if (sortMode == 1) return Long.compare(total(b), total(a));
            if (a.active != b.active) return a.active ? -1 : 1;
            return displayName(a).compareToIgnoreCase(displayName(b)); });
        return out;
    }

    void renderDevices() {
        // summary
        int active = 0, blocked = 0; long session = 0, todaySum = 0; boolean anyUse = false;
        for (ZyxelClient.Device d : devices) {
            if (d.active) active++; if (isBlocked(d)) blocked++;
            long s = sessionUse(d); if (s >= 0) { session += s; anyUse = true; }
            if (total(d) >= 0) todaySum += Math.max(0, prefs.getLong("use_today_" + d.mac, 0));
        }
        LinearLayout sum = card();
        LinearLayout stats = row();
        stats.addView(stat(String.valueOf(active), "متصل"));
        stats.addView(stat(String.valueOf(devices.size()), "جهاز"));
        stats.addView(stat(String.valueOf(blocked), "محظور"));
        sum.addView(stats);
        if (anyUse) {
            TextView use = center("الجلسة " + fmtBytes(session)
                    + "   •   اليوم " + fmtBytes(todaySum), 13, MINT, true);
            use.setPadding(0, dp(12), 0, 0); sum.addView(use);
        }
        content.addView(sum);

        LinearLayout tools = col(); tools.setPadding(dp(16), dp(2), dp(16), 0);
        EditText search = input("بحث", query, false);
        search.addTextChangedListener(new TextWatcher() {
            public void beforeTextChanged(CharSequence s, int a, int b, int c) {}
            public void onTextChanged(CharSequence s, int a, int b, int c) {
                query = s.toString(); renderListOnly(); }
            public void afterTextChanged(Editable s) {} });
        tools.addView(search);
        LinearLayout bar = row();
        Button refresh = btn(refreshing ? "جارٍ التحديث…" : "تحديث", ELEV, TEXT);
        refresh.setTextSize(12);
        LinearLayout.LayoutParams rp = new LinearLayout.LayoutParams(0, dp(44), 1);
        rp.setMargins(dp(3), dp(4), dp(3), dp(4)); refresh.setLayoutParams(rp);
        refresh.setOnClickListener(v -> reload(false)); bar.addView(refresh);
        String[] sorts = {"المتصل", "الاستهلاك"};
        for (int i = 0; i < sorts.length; i++) {
            final int m = i;
            Button sb = btn(sorts[i], sortMode == m ? MINT : ELEV,
                    sortMode == m ? Color.BLACK : TEXT);
            sb.setTextSize(12);
            LinearLayout.LayoutParams sp = new LinearLayout.LayoutParams(0, dp(44), 1);
            sp.setMargins(dp(3), dp(4), dp(3), dp(4)); sb.setLayoutParams(sp);
            sb.setOnClickListener(v -> { sortMode = m; render(); });
            bar.addView(sb);
        }
        tools.addView(bar);
        content.addView(tools);
        renderListOnly();
    }

    void renderListOnly() {
        // remove old device cards (tagged) then re-add
        for (int i = content.getChildCount() - 1; i >= 0; i--)
            if ("device".equals(content.getChildAt(i).getTag()))
                content.removeViewAt(i);
        List<ZyxelClient.Device> list = visibleDevices();
        if (list.isEmpty() && refreshing && devices.isEmpty()) { skeleton(); return; }
        if (list.isEmpty()) {
            LinearLayout c = card(); c.setTag("device");
            c.addView(center(devices.isEmpty()
                    ? "لا توجد أجهزة"
                    : "لا توجد نتائج مطابقة", 15, MUTED, false));
            content.addView(c); return;
        }
        for (ZyxelClient.Device d : list) {
            LinearLayout c = card(); c.setTag("device");
            LinearLayout top = row();
            TextView name = tv(displayName(d), 16, TEXT, true);
            name.setLayoutParams(new LinearLayout.LayoutParams(0,
                    ViewGroup.LayoutParams.WRAP_CONTENT, 1));
            top.addView(name);
            top.addView(chip(d.active ? "متصل" : "غير نشط",
                    d.active ? MINT : ELEV, d.active ? Color.BLACK : MUTED));
            if (isBlocked(d)) top.addView(chip("محظور", RED, Color.WHITE));
            c.addView(top);
            StringBuilder sub = new StringBuilder();
            sub.append(d.ip).append("  •  ").append(d.mac);
            if (!d.type.isEmpty()) sub.append("  •  ").append(d.type);
            if (!d.ssid.isEmpty()) sub.append("  •  ").append(d.ssid);
            TextView meta = tv(sub.toString(), 12, MUTED, false);
            meta.setPadding(0, dp(4), 0, dp(2)); c.addView(meta);
            if (total(d) >= 0) {
                long today = prefs.getLong("use_today_" + d.mac, -1);
                LinearLayout u = row(); u.setPadding(0, dp(8), 0, dp(4));
                u.addView(stat(fmtBytes(total(d)), "الكلي"));
                u.addView(stat(fmtBytes(sessionUse(d)), "الجلسة"));
                u.addView(stat(fmtBytes(today), "اليوم"));
                c.addView(u);
            }
            LinearLayout actions = row();
            Button rename = btn("تسمية", ELEV, TEXT);
            rename.setLayoutParams(new LinearLayout.LayoutParams(0, dp(48), 1));
            rename.setOnClickListener(v -> renameDialog(d)); actions.addView(rename);
            if (isBlocked(d)) {
                Button un = btn("فك الحظر", MINT, Color.BLACK);
                un.setLayoutParams(new LinearLayout.LayoutParams(0, dp(48), 1));
                un.setOnClickListener(v -> confirm("فك حظر " + displayName(d) + "؟",
                        () -> doUnblock(d)));
                actions.addView(un);
            } else {
                Button bl = btn("حظر الإنترنت", RED, Color.WHITE);
                bl.setLayoutParams(new LinearLayout.LayoutParams(0, dp(48), 1));
                bl.setOnClickListener(v -> confirm("حظر الإنترنت عن " + displayName(d)
                        + "؟ سيظل متصلًا بالشبكة المحلية دون الإنترنت.", () -> doBlock(d)));
                actions.addView(bl);
            }
            c.addView(actions); content.addView(c);
        }
    }

    void renameDialog(ZyxelClient.Device d) {
        EditText e = input("الاسم", displayName(d), false);
        e.setPadding(dp(18), dp(12), dp(18), dp(12));
        new AlertDialog.Builder(this).setTitle("تسمية الجهاز")
                .setMessage(d.mac + "")
                .setView(e)
                .setPositiveButton("حفظ", (dlg, w) -> {
                    String v = e.getText().toString().trim();
                    SharedPreferences.Editor ed = prefs.edit();
                    if (v.isEmpty() || v.equals(d.name))
                        ed.remove("name_" + d.mac.toUpperCase(Locale.US));
                    else ed.putString("name_" + d.mac.toUpperCase(Locale.US), v);
                    ed.apply(); render(); })
                .setNegativeButton("إلغاء", null).show();
    }

    void renderUsage() {
        if (client != null && (client.wanSent >= 0 || client.wanReceived >= 0)) {
            LinearLayout w = card();
            w.addView(tv("إجمالي الشبكة (WAN)", 15, TEXT, true));
            LinearLayout u = row(); u.setPadding(0, dp(8), 0, dp(2));
            u.addView(stat(fmtBytes(client.wanReceived), "تنزيل"));
            u.addView(stat(fmtBytes(client.wanSent), "رفع"));
            long wt = (client.wanSent<0?0:client.wanSent)+(client.wanReceived<0?0:client.wanReceived);
            long base = prefs.getLong("wan_session_base", -1);
            u.addView(stat(fmtBytes(base<0?-1:Math.max(0,wt-base)), "الجلسة"));
            w.addView(u);
            LinearLayout u2 = row();
            u2.addView(stat(fmtBytes(UsageLedger.today(prefs,"WAN")), "اليوم"));
            u2.addView(stat(fmtBytes(UsageLedger.month(prefs,"WAN")), "الشهر"));
            u2.addView(stat(fmtBytes(UsageLedger.all(prefs,"WAN")), "الإجمالي"));
            w.addView(u2); content.addView(w);
        }
        List<ZyxelClient.Device> sorted = new ArrayList<>(devices);
        sorted.sort((a, b) -> Long.compare(total(b), total(a)));
        long max = 0; boolean any = false;
        for (ZyxelClient.Device d : sorted) if (total(d) > max) max = total(d);
        if (sorted.isEmpty()) {
            LinearLayout c = card();
            c.addView(center("لا توجد أجهزة", 15, MUTED, false));
            content.addView(c); renderQos(); return;
        }
        for (ZyxelClient.Device d : sorted) {
            LinearLayout c = card();
            LinearLayout head = row();
            TextView n = tv(displayName(d), 16, TEXT, true);
            n.setLayoutParams(weight(1)); head.addView(n);
            if (total(d) >= 0) { any = true;
                head.addView(tv(fmtBytes(total(d)), 16, MINT, true)); }
            c.addView(head);
            if (total(d) >= 0) {
                LinearLayout barRow = row();
                View fill = new View(this); fill.setBackground(round(MINT, 6));
                float pct = max > 0 ? (float) total(d) / max : 0;
                fill.setLayoutParams(new LinearLayout.LayoutParams(0, dp(8), Math.max(pct, 0.02f)));
                View rest = new View(this); rest.setBackground(round(ELEV, 6));
                rest.setLayoutParams(new LinearLayout.LayoutParams(0, dp(8), Math.max(1 - pct, 0.001f)));
                barRow.addView(fill); barRow.addView(rest);
                LinearLayout.LayoutParams bp = new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, dp(8));
                bp.setMargins(0, dp(10), 0, dp(10)); barRow.setLayoutParams(bp);
                c.addView(barRow);
                LinearLayout u = row();
                u.addView(stat(fmtBytes(d.bytesReceived), "تنزيل"));
                u.addView(stat(fmtBytes(d.bytesSent), "رفع"));
                u.addView(stat(fmtBytes(UsageLedger.today(prefs, d.mac)), "اليوم"));
                u.addView(stat(fmtBytes(UsageLedger.month(prefs, d.mac)), "الشهر"));
                u.addView(stat(fmtBytes(UsageLedger.all(prefs, d.mac)), "الإجمالي"));
                c.addView(u);
            } else {
                TextView na = center("بيانات الاستهلاك غير متاحة", 13, MUTED, false);
                na.setPadding(0, dp(8), 0, dp(2)); c.addView(na);
            }
            addLimitSliders(c, d);
            content.addView(c);
        }
        if (!any) {
            LinearLayout n = card();
            n.addView(center("الراوتر لا يرسل استهلاك كل جهاز. الإجمالي أعلاه إن توفر، وانسخ التشخيص من الإعدادات إن أردت فحص الحقول.", 13, MUTED, false));
            content.addView(n);
        }
        LinearLayout note = card();
        note.addView(center("الاستهلاك يُحسب على الهاتف من عدّادات الراوتر ويُحفظ حتى لو أُغلق التطبيق، مع التتبع في الخلفية من الإعدادات.", 13, MUTED, false));
        Button reset = btn("تصفير عدّادات الاستهلاك", ELEV, TEXT);
        reset.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(48)));
        reset.setOnClickListener(v -> confirm("تصفير كل عدّادات الاستهلاك المحفوظة؟",
                () -> { UsageLedger.resetAll(prefs); snapshotUsage(); render(); }));
        note.addView(reset); content.addView(note);
        renderQos();
    }

    void addLimitSliders(LinearLayout parent, ZyxelClient.Device d) {
        int savedDown = prefs.getInt("limit_down_" + d.mac, 0);
        int savedUp = prefs.getInt("limit_up_" + d.mac, 0);
        TextView title = tv("حد السرعة", 13, TEXT, true);
        title.setPadding(0, dp(14), 0, dp(2)); parent.addView(title);
        SeekBar down = new SeekBar(this); down.setMax(30); down.setProgress(Math.min(savedDown, 30));
        SeekBar up = new SeekBar(this); up.setMax(30); up.setProgress(Math.min(savedUp, 30));
        TextView downVal = center("", 13, MINT, true);
        TextView upVal = center("", 13, MINT, true);
        Runnable upd = () -> {
            downVal.setText(down.getProgress() == 0 ? "بدون حد" : down.getProgress() + " Mbps");
            upVal.setText(up.getProgress() == 0 ? "بدون حد" : up.getProgress() + " Mbps");
        };
        SeekBar.OnSeekBarChangeListener l = new SeekBar.OnSeekBarChangeListener() {
            public void onProgressChanged(SeekBar sb, int v, boolean u) { upd.run(); }
            public void onStartTrackingTouch(SeekBar sb) {}
            public void onStopTrackingTouch(SeekBar sb) {} };
        down.setOnSeekBarChangeListener(l); up.setOnSeekBarChangeListener(l);
        upd.run();
        parent.addView(sliderRow("تنزيل", down, downVal));
        parent.addView(sliderRow("رفع", up, upVal));
        LinearLayout presets = row(); presets.setPadding(0, dp(6), 0, 0);
        int[] vals = {2, 5, 10, 20, 30};
        for (int v : vals) {
            Button pb = btn(v + "", ELEV, TEXT); pb.setTextSize(12);
            LinearLayout.LayoutParams pp = new LinearLayout.LayoutParams(0, dp(40), 1);
            pp.setMargins(dp(3), 0, dp(3), 0); pb.setLayoutParams(pp);
            pb.setOnClickListener(x -> down.setProgress(v));
            presets.addView(pb);
        }
        parent.addView(presets);
        Button apply = btn("تطبيق", MINT, Color.BLACK);
        LinearLayout.LayoutParams ap = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(48));
        ap.setMargins(0, dp(8), 0, 0); apply.setLayoutParams(ap);
        apply.setOnClickListener(v -> {
            int dn = down.getProgress(), uu = up.getProgress();
            apply.setEnabled(false); apply.setText("جارٍ التطبيق…");
            io.execute(() -> {
                try {
                    client.setDeviceLimit(d, dn, uu);
                    prefs.edit().putInt("limit_down_" + d.mac, dn)
                            .putInt("limit_up_" + d.mac, uu).apply();
                    runOnUiThread(() -> { toast(dn == 0 && uu == 0
                            ? "تمت إزالة حد السرعة عن " + displayName(d)
                            : "تم تطبيق حد السرعة على " + displayName(d)); render(); });
                } catch (Exception e) {
                    runOnUiThread(() -> { apply.setEnabled(true);
                        apply.setText("تطبيق"); toast(friendly(e)); });
                } }); });
        parent.addView(apply);
    }
    LinearLayout sliderRow(String label, SeekBar bar, TextView value) {
        LinearLayout r = row(); r.setPadding(0, dp(2), 0, dp(2));
        TextView lab = center(label, 13, MUTED, false);
        lab.setLayoutParams(new LinearLayout.LayoutParams(dp(52),
                ViewGroup.LayoutParams.WRAP_CONTENT));
        bar.setLayoutParams(weight(1));
        bar.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        value.setLayoutParams(new LinearLayout.LayoutParams(dp(84),
                ViewGroup.LayoutParams.WRAP_CONTENT));
        r.addView(lab); r.addView(bar); r.addView(value); return r;
    }

    void renderQos() {
        LinearLayout q = card();
        q.addView(tv("دعم تحديد السرعة", 15, TEXT, true));
        String saved = prefs.getString("qos_probe", "");
        TextView out = tv(saved, 13, MINT, false);
        out.setPadding(0, dp(6), 0, dp(4));
        if (!saved.isEmpty()) q.addView(out);
        LinearLayout acts = row();
        Button probe = btn("فحص", ELEV, TEXT);
        probe.setLayoutParams(new LinearLayout.LayoutParams(0, dp(48), 1));
        probe.setOnClickListener(v -> io.execute(() -> {
            String oid = client != null ? client.probeQos() : null;
            String msg = oid != null ? "مدعوم" : "غير مدعوم على هذا الراوتر";
            prefs.edit().putString("qos_probe", msg).apply();
            runOnUiThread(this::render); }));
        acts.addView(probe);
        Button open = btn("صفحة الراوتر", ELEV, TEXT);
        open.setLayoutParams(new LinearLayout.LayoutParams(0, dp(48), 1));
        open.setOnClickListener(v -> startActivity(new Intent(Intent.ACTION_VIEW,
                Uri.parse("http://" + prefs.getString("host", "192.168.1.1")))));
        acts.addView(open); q.addView(acts);
        content.addView(q);
    }

    void renderBlocks() {
        boolean any = false;
        for (ZyxelClient.BlockRule r : rules) {
            if (!(r.name.startsWith("RouterBlock-") || r.name.startsWith("AbdoBlock-"))) continue; any = true;
            LinearLayout cc = card();
            String name = r.mac;
            for (ZyxelClient.Device d : devices)
                if (d.mac.equalsIgnoreCase(r.mac)) name = displayName(d);
            cc.addView(tv(name, 16, TEXT, true));
            cc.addView(tv(r.mac + (r.enabled ? "  •  مفعّل" : "  •  غير مفعّل"),
                    13, MUTED, false));
            Button un = btn("فك الحظر", MINT, Color.BLACK);
            un.setLayoutParams(new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, dp(48)));
            final String fname = name;
            un.setOnClickListener(v -> confirm("فك حظر " + fname + "؟", () -> io.execute(() -> {
                try { client.unblock(r); refreshData(); runOnUiThread(this::render); }
                catch (Exception e) { runOnUiThread(() -> toast(friendly(e))); } })));
            cc.addView(un); content.addView(cc);
        }
        if (!any) { LinearLayout cc = card();
            cc.addView(center("لا توجد أجهزة محظورة", 15, MUTED, false)); content.addView(cc); }
    }

    void renderSettings() {
        LinearLayout c = card();
        c.addView(tv("الإعدادات", 16, TEXT, true));
        c.addView(tv("العنوان: " + prefs.getString("host", "") + "\nالمستخدم: "
                + prefs.getString("user", "") + "\n" + routerInfo, 14, MUTED, false));
        CheckBox auto = new CheckBox(this);
        auto.setText("تحديث تلقائي كل 30 ثانية"); auto.setTextColor(TEXT);
        auto.setChecked(prefs.getBoolean("auto_refresh", true));
        auto.setOnCheckedChangeListener((v, on) ->
                prefs.edit().putBoolean("auto_refresh", on).apply());
        c.addView(auto);
        CheckBox notify = new CheckBox(this);
        notify.setText("التنبيه عند اتصال جهاز جديد"); notify.setTextColor(TEXT);
        notify.setChecked(prefs.getBoolean("notify_new", true));
        notify.setOnCheckedChangeListener((v, on) ->
                prefs.edit().putBoolean("notify_new", on).apply());
        c.addView(notify);
        Button edit = btn("بيانات الاتصال", ELEV, TEXT);
        edit.setLayoutParams(new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(48)));
        edit.setOnClickListener(v -> showLogin()); c.addView(edit);
        Button logout = btn("تسجيل الخروج", ELEV, TEXT);
        logout.setLayoutParams(new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(48)));
        logout.setOnClickListener(v -> { connected = false; UsageService.manualSessionActive = false; sessionPassword = "";
            ZyxelClient old = client; client = null; sessionBase.clear();
            if (old != null) io.execute(old::logout); showLogin(); });
        c.addView(logout);
        Button reload = btn("إعادة الاتصال", ELEV, TEXT);
        reload.setLayoutParams(new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(48)));
        reload.setOnClickListener(v -> connectAndShow()); c.addView(reload);
        Button forget = btn("حذف كلمة المرور المحفوظة", RED, Color.WHITE);
        forget.setLayoutParams(new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(48)));
        forget.setOnClickListener(v -> confirm("حذف كلمة المرور المحفوظة؟", () -> {
            prefs.edit().remove("pw_iv").remove("pw_ct").apply(); toast("تم الحذف"); }));
        c.addView(forget);
        CheckBox track = new CheckBox(this);
        track.setText("تتبع الاستهلاك في الخلفية كل 5 دقائق");
        track.setTextColor(TEXT);
        track.setChecked(prefs.getBoolean("track_bg", false));
        track.setOnCheckedChangeListener((v, on) -> {
            prefs.edit().putBoolean("track_bg", on).apply();
            Intent svc = new Intent(this, UsageService.class);
            if (on) { if (Build.VERSION.SDK_INT >= 26) startForegroundService(svc);
                      else startService(svc); }
            else stopService(svc);
        });
        c.addView(track);
        Button pppoe = btn("إعدادات PPPoE (تغيير الشركة)", MINT, Color.BLACK);
        pppoe.setLayoutParams(new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(52)));
        pppoe.setOnClickListener(v -> showPppoe());
        c.addView(pppoe);
        Button diagBtn = btn("نسخ تشخيص الاستهلاك", ELEV, TEXT);
        diagBtn.setLayoutParams(new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(48)));
        diagBtn.setOnClickListener(v -> {
            ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("Router diagnostic", diagText()));
            toast("تم نسخ التشخيص"); });
        c.addView(diagBtn);
        TextView ver = center("الإصدار " + VERSION, 12, MUTED, false);
        ver.setPadding(0, dp(14), 0, 0); c.addView(ver);
        content.addView(c);
    }

    // ---------- PPPoE ----------
    void showPppoe() {
        toast("جارٍ قراءة إعدادات PPPoE…");
        io.execute(() -> {
            java.util.List<ZyxelClient.PppoeInfo> list =
                    client != null ? client.pppoeInterfaces() : new ArrayList<>();
            runOnUiThread(() -> {
                if (list.isEmpty()) {
                    new AlertDialog.Builder(this).setTitle("إعدادات PPPoE")
                        .setMessage("لم يتم التعرف على واجهة PPPoE في هذا الراوتر. انسخ التشخيص من الإعدادات وأرسله للفحص.")
                        .setPositiveButton("حسنًا", null).show();
                    return;
                }
                ZyxelClient.PppoeInfo in = list.get(0);
                LinearLayout form = new LinearLayout(this);
                form.setOrientation(LinearLayout.VERTICAL);
                form.setPadding(dp(20), dp(8), dp(20), 0);
                form.addView(tv("الواجهة: " + in.name
                        + (in.encap.isEmpty() ? "" : " • " + in.encap), 13, MUTED, false));
                EditText user = field(form, "اسم مستخدم PPPoE", in.user, false);
                EditText pass = field(form, "كلمة المرور (اتركها فارغة للإبقاء)", "", true);
                EditText vlan = field(form, "VLAN (اختياري)", in.vlan >= 0 ? "" + in.vlan : "", false);
                EditText mtu = field(form, "MTU (اختياري)", in.mtu > 0 ? "" + in.mtu : "", false);
                EditText vpi = field(form, "VPI (ADSL فقط)", in.vpi >= 0 ? "" + in.vpi : "", false);
                EditText vci = field(form, "VCI (ADSL فقط)", in.vci >= 0 ? "" + in.vci : "", false);
                String backup = prefs.getString("pppoe_backup", "");
                if (!backup.isEmpty()) form.addView(tv("نسخة احتياطية سابقة: " + backup, 12, MUTED, false));
                ScrollView sv = new ScrollView(this); sv.addView(form);
                new AlertDialog.Builder(this).setTitle("إعدادات PPPoE")
                    .setView(sv)
                    .setPositiveButton("حفظ على الراوتر", (d, w) -> {
                        String nu = user.getText().toString().trim();
                        if (nu.isEmpty()) { toast("أدخل اسم مستخدم PPPoE"); return; }
                        confirm("سيتم تغيير إعدادات الإنترنت وقد ينقطع الاتصال لحظيًا. متابعة؟", () -> {
                            prefs.edit().putString("pppoe_backup",
                                in.user + " • " + new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US)
                                    .format(new Date())).apply();
                            io.execute(() -> {
                                try {
                                    client.updatePppoe(in, nu, pass.getText().toString(),
                                        num(vlan), num(mtu), num(vpi), num(vci));
                                    runOnUiThread(() -> toast("تم حفظ إعدادات PPPoE والتحقق منها"));
                                } catch (Exception e) {
                                    runOnUiThread(() -> toast(friendly(e)));
                                }
                            });
                        });
                    })
                    .setNegativeButton("إلغاء", null).show();
            });
        });
    }
    EditText field(LinearLayout form, String label, String value, boolean password) {
        TextView l = tv(label, 13, MUTED, false); l.setPadding(0, dp(10), 0, dp(2));
        form.addView(l);
        EditText e = new EditText(this);
        e.setText(value); e.setTextColor(TEXT); e.setBackground(round(INPUT, 10));
        e.setPadding(dp(12), dp(10), dp(12), dp(10));
        e.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        if (password) e.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        form.addView(e); return e;
    }
    int num(EditText e) {
        try { String t = e.getText().toString().trim();
              return t.isEmpty() ? -1 : Integer.parseInt(t); }
        catch (Exception ex) { return -1; }
    }

    // ---------- actions ----------
    void reload(boolean silent) {
        if (refreshing) return; refreshing = true;
        final int gen = ++generation;
        if (!silent) { buildShell(); render(); setStatus("جارٍ التحديث…"); }
        ui.postDelayed(() -> {
            if (gen == generation && refreshing) {
                refreshing = false; connected = false;
                buildShell(); renderError("لم يستجب الراوتر في الوقت المحدد. حاول مرة أخرى.");
            }
        }, 20_000);
        io.execute(() -> {
            try {
                if (client == null) { refreshing = false;
                    runOnUiThread(this::connectAndShow); return; }
                refreshDevices();
                if (gen != generation) return;
                connected = true; refreshing = false;
                runOnUiThread(() -> { if (silent && !query.isEmpty()) { setStatus(routerInfo); } else { buildShell(); render(); } });
                refreshSecondary();
                if (gen == generation) runOnUiThread(() -> { buildShell(); render(); });
            } catch (Exception e) {
                if (gen != generation) return;
                refreshing = false; connected = false;
                runOnUiThread(() -> { buildShell(); renderError(friendly(e)); });
            } });
    }
    void doBlock(ZyxelClient.Device d) {
        io.execute(() -> {
            try { client.block(d); refreshData();
                runOnUiThread(() -> { toast("تم حظر " + displayName(d)); render(); });
            } catch (Exception e) { runOnUiThread(() -> toast(friendly(e))); } });
    }
    void doUnblock(ZyxelClient.Device d) {
        ZyxelClient.BlockRule r = ruleFor(d);
        if (r == null) { toast("القاعدة غير ظاهرة. حدّث القائمة أولًا."); return; }
        io.execute(() -> {
            try { client.unblock(r); refreshData();
                runOnUiThread(() -> { toast("تم فك حظر " + displayName(d)); render(); });
            } catch (Exception e) { runOnUiThread(() -> toast(friendly(e))); } });
    }
    void confirm(String msg, Runnable yes) {
        new AlertDialog.Builder(this).setMessage(msg)
                .setPositiveButton("تأكيد", (d, w) -> yes.run())
                .setNegativeButton("إلغاء", null).show();
    }
}
