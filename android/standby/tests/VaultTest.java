package org.mewedge.standby;

import android.app.*;
import android.content.*;
import android.os.*;
import java.io.*;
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
            j.put("device_token", "and-TEST-ONLY-secret");
            v.save(j);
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
            report.putString(
                "result", "PASS migration, nonexportable key, encrypted storage, tamper, key loss");
            finish(Activity.RESULT_OK, report);
        } catch (Throwable t) {
            report.putString("result", "FAIL " + t.getClass().getSimpleName());
            finish(Activity.RESULT_CANCELED, report);
        }
    }
}
