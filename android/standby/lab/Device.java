package org.mewedge.standby;

import android.content.Context;
import java.util.*;
import org.json.JSONObject;

/** One durable transition before each request, including before an opt-out. */
final class Device {
    private Device() {}
    static String state = "locked", id = "";
    private static JSONObject load(Context c) throws Exception {
        JSONObject j = new Vault(c).load();
        if (!Host.asset(c, "origin").equals(j.optString("origin", Host.asset(c, "origin"))))
            throw new SecurityException();
        return j;
    }
    static void refresh(Context c) {
        state = "locked";
        id = "";
        try {
            JSONObject j = load(c);
            byte[] raw = Vault.seed(j);
            try {
                id = Host.identity(raw);
            } finally {
                Arrays.fill(raw, (byte) 0);
            }
            if (id == null || !id.equals(j.optString("edge_id", id)))
                throw new SecurityException();
            state = j.getString("state");
        } catch (Exception e) {
            id = "";
        }
    }
    static boolean prepare(Context c) {
        try {
            JSONObject j = load(c);
            if (!"bound".equals(j.getString("state")))
                return false;
            byte[] raw = Vault.seed(j);
            j.remove("seed");
            try {
                if (c.getPackageName().equals("org.mewedge.standby.trial"))
                    j.put("wifi_gateway", Host.asset(c, "wifi_gateway"));
                return Host.prepare(Host.directory(c), Host.ca(c), raw, j.toString());
            } finally {
                Arrays.fill(raw, (byte) 0);
            }
        } catch (Exception e) {
            return false;
        }
    }
    static void queueWithdrawal(Vault vault) throws Exception {
        JSONObject j = vault.load();
        if (!j.getString("state").equals("bound") && !j.getString("state").equals("revoking"))
            throw new IllegalStateException();
        vault.save(j.put("state", "revoking"));
    }
    static String change(Context c, String action, String invite, String versions, boolean lab) {
        Vault vault = new Vault(c);
        try {
            JSONObject j = load(c);
            String origin = Host.asset(c, "origin"), current = j.getString("state");
            if (action.equals("bind") && current.equals("new")) {
                JSONObject terms = new JSONObject(versions);
                j.put("origin", origin)
                    .put("state", "pending")
                    .put("device_token", Vault.newToken())
                    .put("agreement_version", terms.getString("agreement_version"))
                    .put("terms_version", terms.getString("terms_version"));
                vault.save(j);
            } else if (action.equals("unregister")
                && (current.equals("bound") || current.equals("revoking"))) {
                queueWithdrawal(vault);
            } else if (!action.equals("recover") || !current.equals("pending")) {
                return "设备状态已变化，请重试";
            }
            JSONObject request = new JSONObject().put("action", action).put("invite", invite);
            for (String field : new String[] {"agreement_version", "terms_version", "device_token"})
                request.put(field, j.getString(field));
            byte[] raw = Vault.seed(j);
            String reply;
            try {
                reply = Host.exchange(raw, origin, Host.ca(c), request.toString(), lab);
            } finally {
                Arrays.fill(raw, (byte) 0);
            }
            if (reply == null)
                return action.equals("unregister") ? "注销待确认，转发已禁用" : "绑定待确认，请恢复绑定";
            JSONObject data = new JSONObject(reply);
            if (data.has("error")) {
                if (action.equals("unregister"))
                    return "注销未确认，请在门户核实";
                int status = data.getInt("error");
                // An authorization error on a retry cannot tell us whether the original
                // bind committed. Keep its credential until the owner resolves it.
                if (action.equals("recover") && (status == 401 || status == 403))
                    return "恢复未获授权，已保留本机凭据。请核对门户后重试";
                if (action.equals("bind") && status >= 400 && status <= 409) {
                    vault.save(new JSONObject().put("seed", j.getString("seed")).put("state", "new"));
                    return "未确认有效绑定，请在门户核实后重新绑定";
                }
                return "绑定待确认，请稍后恢复";
            }
            if (action.equals("unregister")) {
                if (!data.getBoolean("unregistered"))
                    throw new SecurityException();
                vault.erase();
                return "本机已注销";
            }
            for (String field : new String[] {"edge_id", "gateway_id", "owner_id", "subject_id"})
                j.put(field, data.getString(field));
            if (lab)
                j.put("admission", data.getString("admission"));
            vault.save(j.put("state", "bound"));
            return "设备已绑定";
        } catch (Exception e) {
            return "设备状态未确认，请核实本机存储与门户记录";
        }
    }
}
