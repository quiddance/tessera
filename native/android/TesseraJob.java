package dance.quid.tessera;

import java.io.File;
import java.nio.charset.StandardCharsets;

/** Application-owned job. Serialize calls and close when leaving the view. */
public final class TesseraJob implements AutoCloseable {
    private long handle;
    private static native long begin(int op, byte[] db, byte[] input, byte[] value, byte[] target, int rights);
    private static native long beginNamed(int mode, byte[] db, byte[] input, byte[] scheme,
            byte[] name, byte[] model, byte[] platform);
    private static native int read(long handle, int op, byte[] out);
    private static native int respond(long handle, int kind, byte[] value);
    private static native int snapshot(long handle, int[] out);
    public synchronized int[] status() {
        int[] out = new int[8];
        if (snapshot(live(), out) != 0) throw new IllegalStateException();
        return out;
    }
    private static native void stop(long handle, boolean release);

    static { System.loadLibrary("tessera_jobs"); }

    private static byte[] utf8(String value) { return value.getBytes(StandardCharsets.UTF_8); }

    private TesseraJob(long value) {
        if (value == 0) throw new IllegalArgumentException("Unavailable operation");
        handle = value;
    }
    private static TesseraJob create(int op, File db, byte[] input, String value, String target, int rights) {
        return new TesseraJob(begin(op, database(db), input, utf8(value), utf8(target), rights));
    }
    private static byte[] database(File db) {
        if (!db.isAbsolute()) throw new IllegalArgumentException("Use a private absolute path");
        // Android may alias /data/user/0 to /data/data. Resolve only the trusted
        // parent so SQLite can continue refusing symlinks at the selected leaf.
        try {
            File parent = db.getParentFile();
            if (parent == null) throw new IllegalArgumentException();
            File path = new File(parent.getCanonicalFile(), db.getName());
            return utf8(path.getPath());
        } catch (java.io.IOException unavailable) {
            throw new IllegalStateException("Private storage unavailable");
        }
    }
    private static byte[] path(File file) { return utf8(file == null ? "" : file.getPath()); }
    public static TesseraJob inspect(File db) { return create(0, db, new byte[0], "", "", 0); }
    public static TesseraJob activate(File db, File backup) { return create(1, db, path(backup), "", "", 0); }
    public static TesseraJob refresh(File db) { return create(3, db, new byte[0], "", "", 0); }
    public static TesseraJob rotate(File db, File backup) { return create(4, db, path(backup), "", "", 0); }
    public static TesseraJob preview(File db, File kit) { return create(7, db, path(kit), "", "", 0); }
    public static TesseraJob recoverConfirmed(File db, File kit, String head) {
        return create(8, db, path(kit), head, "", 0);
    }
    public static TesseraJob resumeRecovery(File db, File kit) { return create(9, db, path(kit), "", "", 0); }
    public static TesseraJob manage(File db, int action, String identity, String head, String device, int rights) {
        if (action < 1 || action > 3) throw new IllegalArgumentException();
        return create(10 + action, db, utf8(identity), head, device, rights);
    }
    public static TesseraJob pair(File db, int mode, String scheme, byte[] payload) {
        if (mode < 1 || mode > 4) throw new IllegalArgumentException();
        return create(20 + mode, db, payload, scheme, "", 0);
    }
    /** Only pass user-reviewed display details. Notice 7 carries JSON. Reply with its id only. */
    public static TesseraJob pairWithInfo(File db, int mode, String scheme, byte[] payload,
            String name, String model, String platform) {
        if (mode < 1 || mode > 4) throw new IllegalArgumentException();
        return new TesseraJob(beginNamed(mode, database(db), payload, utf8(scheme),
                utf8(name), utf8(model), utf8(platform)));
    }
    private long live() {
        if (handle == 0) throw new IllegalStateException("Job closed");
        return handle;
    }
    public synchronized int poll(byte[] result) { return read(live(), 0, result); }
    /** High 16 bits are the notice kind, low 16 the length. Negative means error. */
    public synchronized int notice(byte[] out) { return read(live(), 1, out); }
    public synchronized int reply(int kind, byte[] value) { return respond(live(), kind, value); }
    public synchronized void cancel() { stop(live(), false); }
    @Override public synchronized void close() {
        if (handle != 0) stop(handle, true);
        handle = 0;
    }
}
