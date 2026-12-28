package com.abdo.router40;
import android.content.SharedPreferences;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
/** Local per-device GB ledger: delta accounting over router counters.
 *  Persists last counter + accumulated down/up for today, month, all-time.
 *  Counter reset (router reboot / wrap): delta = current value.
 *  First sighting: baseline only, nothing counted (no invented history). */
public class UsageLedger {
    static long delta(long last, long cur) {
        if (cur < 0) return 0;
        if (last < 0) return 0;          // first sighting = baseline
        if (cur >= last) return cur - last;
        return cur;                      // reset/wrap: count since reboot
    }
    public static void accumulate(SharedPreferences p, String id, long sent, long recv) {
        if (sent < 0 && recv < 0) return;
        String day = new SimpleDateFormat("yyyy-MM-dd", Locale.US).format(new Date());
        String mon = day.substring(0, 7);
        SharedPreferences.Editor e = p.edit();
        long dDown = delta(p.getLong("led_last_r_" + id, -1), recv);
        long dUp = delta(p.getLong("led_last_s_" + id, -1), sent);
        if (recv >= 0) e.putLong("led_last_r_" + id, recv);
        if (sent >= 0) e.putLong("led_last_s_" + id, sent);
        add(e, p, "led_day_" + day + "_" + id, dDown, dUp);
        add(e, p, "led_mon_" + mon + "_" + id, dDown, dUp);
        add(e, p, "led_all_" + id, dDown, dUp);
        e.putLong("led_updated_" + id, System.currentTimeMillis());
        e.apply();
    }
    private static void add(SharedPreferences.Editor e, SharedPreferences p,
                            String k, long down, long up) {
        e.putLong(k + "_r", p.getLong(k + "_r", 0) + down);
        e.putLong(k + "_s", p.getLong(k + "_s", 0) + up);
    }
    public static long today(SharedPreferences p, String id) {
        String day = new SimpleDateFormat("yyyy-MM-dd", Locale.US).format(new Date());
        return sum(p, "led_day_" + day + "_" + id);
    }
    public static long month(SharedPreferences p, String id) {
        String mon = new SimpleDateFormat("yyyy-MM", Locale.US).format(new Date());
        return sum(p, "led_mon_" + mon + "_" + id);
    }
    public static long all(SharedPreferences p, String id) { return sum(p, "led_all_" + id); }
    private static long sum(SharedPreferences p, String k) {
        long r = p.getLong(k + "_r", -1), s = p.getLong(k + "_s", -1);
        return (r < 0 && s < 0) ? -1 : Math.max(0, r) + Math.max(0, s);
    }
    public static void resetAll(SharedPreferences p) {
        SharedPreferences.Editor e = p.edit();
        for (String k : p.getAll().keySet()) if (k.startsWith("led_")) e.remove(k);
        e.apply();
    }
}
