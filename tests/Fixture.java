package dance.quid.tessera;

import android.app.Activity;
import android.os.Bundle;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.json.JSONObject;

/** Disposable, isolated emulator only. No input, exported data or UI. */
public final class Fixture extends Activity {
    private static final java.util.concurrent.atomic.AtomicBoolean started = new java.util.concurrent.atomic.AtomicBoolean();
    private static JSONObject finishJob(TesseraJob job, boolean denied) throws Exception {
        try (TesseraJob current = job) {
            byte[] bytes = new byte[16384];
            for (int retries = 0; retries < 2000; retries++) {
                int n = current.poll(bytes);
                if (n == 0) { Thread.sleep(20); continue; }
                if (n == -2 && denied) return null;
                if (n < 0 || denied) throw new AssertionError("status " + n + " stage " + current.status()[0]);
                return new JSONObject(new String(bytes, 0, n, StandardCharsets.UTF_8));
            }
            throw new AssertionError("timeout");
        }
    }

    private static byte[] receive(TesseraJob job, int kind) throws Exception {
        byte[] data = new byte[512], response = new byte[16384];
        try {
            for (int retries = 0; retries < 1500; retries++) {
                int n = job.notice(data);
                if (n == 0) {
                    int result = job.poll(response);
                    if (result != 0) throw new AssertionError("waiting for " + kind + ", got result " + result + " stage " + job.status()[0]);
                    Thread.sleep(20);
                    continue;
                }
                if ((n >>> 16) != kind) throw new AssertionError("notice");
                return Arrays.copyOf(data, n & 65535);
            }
            throw new AssertionError("timeout waiting for " + kind);
        } finally { Arrays.fill(data, (byte)0); }
    }

    private void exercise() throws Exception {
        TesseraKeys.initialize(this);
        File dir = new File(getNoBackupFilesDir(), java.util.UUID.randomUUID().toString());
        if (!dir.mkdir()) throw new AssertionError("directory");
        File a = new File(dir, "first.db"), b = new File(dir, "second.db");
        File c = new File(dir, "third.db"), kit = new File(dir, "kit");
        android.util.Log.i("TesseraFixture", "Step 1");
        JSONObject first = finishJob(TesseraJob.activate(a, kit), false);
        android.util.Log.i("TesseraFixture", "Step 2");
        finishJob(TesseraJob.inspect(a), false);
        android.util.Log.i("TesseraFixture", "Inspect passed");
        finishJob(TesseraJob.refresh(a), false);
        android.util.Log.i("TesseraFixture", "Reopen passed");
        try (TesseraJob owner = TesseraJob.pairWithInfo(a, 2, "example", new byte[0], "Host", "Tablet", "Android")) {
            byte[] qr = receive(owner, 2);
            try (TesseraJob guest = TesseraJob.pairWithInfo(b, 4, "example", qr, "Guest", "Phone", "Android")) {
                Arrays.fill(qr, (byte)0);
                receive(guest, 6);
                JSONObject request = new JSONObject(new String(receive(owner, 7), StandardCharsets.UTF_8));
                if (!request.getJSONObject("info").getString("name").equals("Guest")) throw new AssertionError("name");
                byte[] target = request.getString("id").getBytes(StandardCharsets.UTF_8);
                if (owner.reply(7, target) != 0) throw new AssertionError("approval");
                android.util.Log.i("TesseraFixture", "Step 3");
                finishJob(owner, false);
                android.util.Log.i("TesseraFixture", "Step 4");
                finishJob(guest, false);
            }
        }
        android.util.Log.i("TesseraFixture", "Step 5");
        if (finishJob(TesseraJob.refresh(b), false).getInt("rights") != 4) throw new AssertionError("rights");
        android.util.Log.i("TesseraFixture", "Step 6");
        JSONObject review = finishJob(TesseraJob.preview(c, kit), false);
        if (review.getInt("deviceCount") != 2) throw new AssertionError("count");
        android.util.Log.i("TesseraFixture", "Step 7");
        finishJob(TesseraJob.recoverConfirmed(c, kit, review.getString("head")), false);
        android.util.Log.i("TesseraFixture", "Step 8");
        finishJob(TesseraJob.refresh(a), true);
        finishJob(TesseraJob.refresh(b), true);
        android.util.Log.i("TesseraFixture", "Step 9");
        JSONObject after = finishJob(TesseraJob.refresh(c), false);
        if (!first.getString("identity").equals(after.getString("identity"))) throw new AssertionError("identity");
        android.util.Log.i("TesseraFixture", "Step 10");
        finishJob(TesseraJob.manage(c, 3, after.getString("identity"), after.getString("head"), "", 0), false);
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        if (!started.compareAndSet(false, true)) return;
        new Thread(() -> {
            try {
                exercise();
                android.util.Log.i("TesseraFixture", "PASS Android Keystore, pairing, takeover and closure");
            } catch (Throwable e) {
                android.util.Log.e("TesseraFixture", "FAIL " + e.getClass().getSimpleName() + " at "
                    + e.getStackTrace()[0].getLineNumber() + " " + (e instanceof AssertionError ? e.getMessage() : ""));
            } finally { runOnUiThread(this::finish); }
        }).start();
    }
}
