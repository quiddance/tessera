package dance.quid.tessera;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.security.KeyStore;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Process-local bridge. Initialize from the application before starting native jobs. */
public final class TesseraKeys {
    private static File root;
    private TesseraKeys() {}
    private static native boolean initializeNative();

    public static synchronized void initialize(Context app) {
        System.loadLibrary("tessera");
        File parent = app.getApplicationContext().getNoBackupFilesDir();
        if (parent == null) throw new IllegalStateException();
        File dir = new File(parent, "tessera-keys");
        if ((!dir.isDirectory() && !dir.mkdir()) || !initializeNative()) {
            throw new IllegalStateException();
        }
        root = dir;
    }

    private static synchronized boolean record(boolean create, byte[] id, byte[] data) {
        if (root == null || id.length != 32 || data.length != 64) return false;
        String alias = "tessera.v1." + Base64.encodeToString(id,
            Base64.NO_WRAP | Base64.NO_PADDING | Base64.URL_SAFE);
        File file = new File(root, alias);
        try {
            KeyStore keys = KeyStore.getInstance("AndroidKeyStore");
            keys.load(null);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            if (create) {
                if (keys.containsAlias(alias) || !file.createNewFile()) return false;
                KeyGenerator generator = KeyGenerator.getInstance("AES", "AndroidKeyStore");
                generator.init(new KeyGenParameterSpec.Builder(alias,
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setRandomizedEncryptionRequired(true).build());
                cipher.init(Cipher.ENCRYPT_MODE, generator.generateKey());
                cipher.updateAAD(id);
                if (cipher.getIV().length != 12) return false;
                try (FileOutputStream out = new FileOutputStream(file)) {
                    out.write(cipher.getIV());
                    out.write(cipher.doFinal(data));
                    out.getFD().sync();
                }
            } else {
                byte[] sealed = new byte[92];
                try (java.io.DataInputStream in = new java.io.DataInputStream(new FileInputStream(file))) {
                    in.readFully(sealed);
                    if (in.read() != -1) return false;
                }
                SecretKey key = (SecretKey)keys.getKey(alias, null);
                if (key == null) return false;
                cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, sealed, 0, 12));
                cipher.updateAAD(id);
                byte[] plain = cipher.doFinal(sealed, 12, 80);
                try {
                    if (plain.length != data.length) return false;
                    System.arraycopy(plain, 0, data, 0, data.length);
                } finally {
                    Arrays.fill(plain, (byte)0);
                }
            }
            return true;
        } catch (Exception unavailable) {
            return false;
        }
    }
}
