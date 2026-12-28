package com.abdo.router40;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.util.Base64;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
/** Foreground poller: every 5 minutes logs into the router, reads counters,
 *  feeds UsageLedger, logs out. Needs saved password; stops itself without it.
 *  shortcut: polling misses traffic between polls only if counters reset in
 *  between; upgrade path is shorter interval at battery cost. */
public class UsageService extends Service {
    /** True while Abdo's manual session is open: background poll must not
     *  log in (router allows one session; it would evict him). */
    public static volatile boolean manualSessionActive = false;
    private final ExecutorService io = Executors.newSingleThreadExecutor();
    private final Handler h = new Handler(Looper.getMainLooper());
    private final Runnable tick = new Runnable() {
        public void run() { poll(); h.postDelayed(this, 5 * 60_000); }
    };
    public IBinder onBind(Intent i) { return null; }
    public int onStartCommand(Intent i, int f, int id) {
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (Build.VERSION.SDK_INT >= 26)
            nm.createNotificationChannel(new NotificationChannel("usage",
                    "تتبع الاستهلاك", NotificationManager.IMPORTANCE_LOW));
        Notification.Builder b = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(this, "usage") : new Notification.Builder(this);
        startForeground(40, b.setSmallIcon(android.R.drawable.stat_sys_download_done)
                .setContentTitle("Router 4.0")
                .setContentText("تتبع استهلاك الأجهزة يعمل").build());
        h.removeCallbacks(tick); h.post(tick);
        return START_STICKY;
    }
    public void onDestroy() { h.removeCallbacks(tick); io.shutdownNow(); super.onDestroy(); }
    private String loadPassword(SharedPreferences p) {
        try {
            String iv = p.getString("pw_iv", ""), ct = p.getString("pw_ct", "");
            if (iv.isEmpty() || ct.isEmpty()) return "";
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore"); ks.load(null);
            SecretKey k = ((KeyStore.SecretKeyEntry) ks.getEntry("abdo_router", null)).getSecretKey();
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, k,
                    new GCMParameterSpec(128, Base64.decode(iv, Base64.DEFAULT)));
            return new String(c.doFinal(Base64.decode(ct, Base64.DEFAULT)), StandardCharsets.UTF_8);
        } catch (Exception e) { return ""; }
    }
    private void poll() {
        io.execute(() -> {
            SharedPreferences p = getSharedPreferences("router", MODE_PRIVATE);
            if (!p.getBoolean("track_bg", false)) { stopSelf(); return; }
            if (manualSessionActive) return;  // never evict the manual session
            String pass = loadPassword(p);
            if (pass.isEmpty()) return;
            ZyxelClient c = new ZyxelClient(p.getString("host", "192.168.1.1"),
                    p.getBoolean("https", false));
            try {
                c.login(p.getString("user", "admin"), pass);
                for (ZyxelClient.Device d : c.devices())
                    UsageLedger.accumulate(p, d.mac, d.bytesSent, d.bytesReceived);
                if (c.wanSent >= 0 || c.wanReceived >= 0)
                    UsageLedger.accumulate(p, "WAN", c.wanSent, c.wanReceived);
            } catch (Exception ignored) {
            } finally { c.logout(); }
        });
    }
}
