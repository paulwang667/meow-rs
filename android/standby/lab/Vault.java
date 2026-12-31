package org.mewedge.standby;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import android.util.Base64;
import java.io.*;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.*;
import java.util.Arrays;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import org.json.JSONObject;

/** One atomic, authenticated envelope for identity, pending operations and grants. */
final class Vault {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String PROVIDER = "AndroidKeyStore";
    private final String alias;
    private final File dir;
    final File file;
    private final AtomicFile atomic;
    Vault(Context c) {
        this(new File(Host.directory(c)), c.getPackageName() + ".device.v1");
    }
    Vault(File dir, String alias) {
        this.dir = dir;
        this.alias = alias;
        file = new File(dir, "device.v1");
        atomic = new AtomicFile(file);
    }
    private KeyStore store() throws Exception {
        KeyStore ks = KeyStore.getInstance(PROVIDER);
        ks.load(null);
        return ks;
    }
    private SecretKey key() throws Exception {
        SecretKey k = (SecretKey) store().getKey(alias, null);
        if (k == null)
            throw new KeyStoreException("missing vault key");
        return k;
    }
    private void createKey() throws Exception {
        KeyGenerator g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER);
        g.init(new KeyGenParameterSpec
                   .Builder(alias, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                   .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                   .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                   .setKeySize(256)
                   .setRandomizedEncryptionRequired(true)
                   .build());
        g.generateKey();
    }
    static byte[] seed(JSONObject state) throws Exception {
        byte[] raw = Base64.decode(state.getString("seed"), Base64.NO_WRAP);
        if (raw.length != 32)
            throw new IOException("invalid seed");
        return raw;
    }
    static String newToken() {
        byte[] b = new byte[32];
        RANDOM.nextBytes(b);
        StringBuilder s = new StringBuilder("and-");
        for (byte v : b)
            s.append(Character.forDigit((v & 255) >> 4, 16)).append(Character.forDigit(v & 15, 16));
        Arrays.fill(b, (byte) 0);
        return s.toString();
    }
    private JSONObject read() throws Exception {
        byte[] b = atomic.readFully();
        if (b.length < 30 || b[0] != 1)
            throw new IOException("bad envelope");
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, b, 1, 12));
        c.updateAAD(alias.getBytes(StandardCharsets.UTF_8));
        byte[] raw = c.doFinal(b, 13, b.length - 13);
        try {
            return new JSONObject(new String(raw, StandardCharsets.UTF_8));
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
    }
    void save(JSONObject state) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key());
        c.updateAAD(alias.getBytes(StandardCharsets.UTF_8));
        byte[] iv = c.getIV();
        if (iv.length != 12)
            throw new IOException("bad IV");
        byte[] raw = state.toString().getBytes(StandardCharsets.UTF_8);
        byte[] sealed;
        try {
            sealed = c.doFinal(raw);
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
        FileOutputStream out = atomic.startWrite();
        try {
            out.write(1);
            out.write(iv);
            out.write(sealed);
            out.getFD().sync();
        } catch (Exception e) {
            atomic.failWrite(out);
            throw e;
        }
        atomic.finishWrite(out);
        // AtomicFile may log rename failures. Never send a request before durable read-back.
        if (!Arrays.equals(sealed, Arrays.copyOfRange(atomic.readFully(), 13, 13 + sealed.length)))
            throw new IOException("persist failed");
    }
    // The Android 15 runtime lacks Files.readString. Reject malformed UTF-8
    // before migrating or deleting any legacy credentials.
    private static String legacyText(File file) throws IOException {
        byte[] bytes = Files.readAllBytes(file.toPath());
        try {
            return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }
    private void removeLegacy() throws IOException {
        for (String name : new String[] {"edge.json", "admission", "edge.key"})
            Files.deleteIfExists(new File(dir, name).toPath());
    }
    JSONObject load() throws Exception {
        if (!file.exists()) {
            if (store().containsAlias(alias))
                throw new IOException("lost envelope");
            File old = new File(dir, "edge.key"), cfg = new File(dir, "edge.json"),
                 grant = new File(dir, "admission");
            if (!old.exists() && (cfg.exists() || grant.exists()))
                throw new IOException("incomplete legacy identity");
            byte[] raw = old.exists() ? Files.readAllBytes(old.toPath()) : new byte[32];
            if (!old.exists())
                RANDOM.nextBytes(raw);
            try {
                if (raw.length != 32)
                    throw new IOException("invalid legacy identity");
                JSONObject data = new JSONObject()
                                      .put("seed", Base64.encodeToString(raw, Base64.NO_WRAP))
                                      .put("state", "new");
                if (cfg.exists()) {
                    JSONObject legacy = new JSONObject(legacyText(cfg));
                    if (!legacy.getString("edge_id").equals(Host.identity(raw))
                        || !legacy.getString("device_token").startsWith("and-"))
                        throw new IOException("wrong legacy binding");
                    for (String name : new String[] {"edge_id", "gateway_id", "owner_id", "subject_id",
                             "device_token", "agreement_version", "terms_version"})
                        data.put(name, legacy.getString(name));
                    data.put("origin", legacy.getString("controller_url")).put("state", "bound");
                    if (grant.exists())
                        data.put("admission", legacyText(grant));
                }
                createKey();
                save(data);
            } finally {
                Arrays.fill(raw, (byte) 0);
            }
        }
        JSONObject restored = read();
        removeLegacy();
        return restored;
    }
    void erase() throws Exception {
        removeLegacy();
        store().deleteEntry(alias);
        atomic.delete();
        if (file.exists() || store().containsAlias(alias))
            throw new IOException("erase failed");
    }
}
