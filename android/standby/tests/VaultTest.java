package org.mewedge.standby;

import android.app.*;
import android.content.*;
import android.os.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyStore;
import java.util.Arrays;
import org.json.JSONObject;

/** Run only in the disposable emulator test package before enrollment. */
public final class VaultTest extends Instrumentation {
    @Override
    public void onCreate(Bundle args) {
        Context c = getTargetContext();
        Bundle report = new Bundle();
        try {
            if (!"ranchu".equals(Build.HARDWARE) || !"org.mewedge.standby.lab".equals(c.getPackageName()))
                throw new SecurityException();
            File dir = c.getDir("vault-test", 0);
            Vault v = new Vault(dir, "m5.isolated.test");
            v.erase();
            byte[] seed = new byte[32];
            Arrays.fill(seed, (byte) 93);
            Files.write(new File(dir, "edge.key").toPath(), seed);
            JSONObject j = v.load();
            if (!Arrays.equals(seed, Vault.seed(j)) || new File(dir, "edge.key").exists())
                throw new AssertionError("migration");
            v.erase();
            File old = new File(dir, "edge.json"), grant = new File(dir, "admission");
            Files.write(new File(dir, "edge.key").toPath(), seed);
            JSONObject legacy = new JSONObject()
                                    .put("controller_url", "https://10.0.2.2:18445")
                                    .put("edge_id", Host.identity(seed))
                                    .put("device_token", "and-TEST-ONLY-secret");
            for (String name :
                new String[] {"gateway_id", "owner_id", "subject_id", "agreement_version", "terms_version"})
                legacy.put(name, "test");
            Files.write(old.toPath(), legacy.toString().getBytes(StandardCharsets.UTF_8));
            Files.write(grant.toPath(), new byte[] {(byte) 0xff});
            try {
                v.load();
                throw new AssertionError("malformed grant");
            } catch (java.nio.charset.CharacterCodingException expected) {
                if (!old.exists() || !grant.exists() || !new File(dir, "edge.key").exists()
                    || v.file.exists())
                    throw new AssertionError("destructive migration");
            }
            Files.write(grant.toPath(), "test-grant".getBytes(StandardCharsets.UTF_8));
            j = v.load();
            if (!"bound".equals(j.getString("state")) || !"test-grant".equals(j.getString("admission"))
                || !"and-TEST-ONLY-secret".equals(j.getString("device_token"))
                || !Arrays.equals(seed, Vault.seed(j)) || old.exists() || grant.exists()
                || new File(dir, "edge.key").exists())
                throw new AssertionError("bound migration");
            j.put("state", "pending");
            v.save(j);
            if (!"pending".equals(v.load().getString("state")))
                throw new AssertionError("pending");
            j.put("state", "bound");
            v.save(j);
            Device.queueWithdrawal(v);
            if (!"revoking".equals(v.load().getString("state")))
                throw new AssertionError("offline opt-out");
            byte[] raw = Files.readAllBytes(v.file.toPath());
            if (new String(raw).contains("TEST-ONLY")
                || !v.load().getString("device_token").equals("and-TEST-ONLY-secret"))
                throw new AssertionError("storage");
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            if (ks.getKey("m5.isolated.test", null).getEncoded() != null)
                throw new AssertionError("exportable");
            raw[raw.length - 1] ^= 1;
            Files.write(v.file.toPath(), raw);
            try {
                v.load();
                throw new AssertionError("tamper");
            } catch (Exception expected) {
            }
            raw[raw.length - 1] ^= 1;
            Files.write(v.file.toPath(), raw);
            ks.deleteEntry("m5.isolated.test");
            try {
                v.load();
                throw new AssertionError("lost key");
            } catch (Exception expected) {
            }
            if (ks.containsAlias("m5.isolated.test"))
                throw new AssertionError("silently replaced");
            v.erase();
            report.putString("result",
                "PASS seed and bound migration, pending, nonexportable key, encrypted storage, tamper, key "
                    + "loss");
            finish(Activity.RESULT_OK, report);
        } catch (Throwable t) {
            report.putString("result",
                "FAIL " + t.getClass().getSimpleName() + " at " + t.getStackTrace()[0]
                    + (t instanceof NoSuchMethodError ? " " + t.getMessage() : ""));
            finish(Activity.RESULT_CANCELED, report);
        }
    }
}
