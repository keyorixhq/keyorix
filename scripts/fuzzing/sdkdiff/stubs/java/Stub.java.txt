// Java-SDK leg of the cross-SDK differential: one flat JSON object of strings
// on stdin, one JSON object on stdout. Calls the SDK; never prints the token.
// Run as: java -cp <sdk classes dir>:<dir of Stub.class> Stub   (the harness
// compiles it with javac against the SDK sources when a JDK is present).
import com.keyorix.*;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class Stub {
    // parse a flat {"k":"v",...} object of string values (all the harness sends)
    static Map<String, String> parse(String s) {
        Map<String, String> m = new HashMap<>();
        int i = s.indexOf('{') + 1;
        while (i < s.length()) {
            int ks = s.indexOf('"', i);
            if (ks < 0) break;
            StringBuilder k = new StringBuilder();
            int[] pos = {ks + 1};
            str(s, pos, k);
            int colon = s.indexOf(':', pos[0]);
            int vs = s.indexOf('"', colon);
            if (vs < 0) break;
            StringBuilder v = new StringBuilder();
            pos[0] = vs + 1;
            str(s, pos, v);
            m.put(k.toString(), v.toString());
            i = pos[0];
        }
        return m;
    }

    static void str(String s, int[] pos, StringBuilder out) {
        int i = pos[0];
        while (i < s.length() && s.charAt(i) != '"') {
            char c = s.charAt(i++);
            if (c == '\\') {
                char e = s.charAt(i++);
                switch (e) {
                    case 'n': out.append('\n'); break;
                    case 't': out.append('\t'); break;
                    case 'r': out.append('\r'); break;
                    case 'b': out.append('\b'); break;
                    case 'f': out.append('\f'); break;
                    case 'u': out.append((char) Integer.parseInt(s.substring(i, i + 4), 16)); i += 4; break;
                    default: out.append(e);
                }
            } else {
                out.append(c);
            }
        }
        pos[0] = i + 1;
    }

    static String sha(String v) throws Exception {
        byte[] h = MessageDigest.getInstance("SHA-256").digest(v.getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 6; i++) sb.append(String.format("%02x", h[i]));
        return sb.toString();
    }

    static String out(String status, String cls, Integer http, String nat, long id, String valueSha, int count) {
        StringBuilder sb = new StringBuilder("{\"status\":\"" + status + "\",\"count\":" + count);
        if (cls != null) sb.append(",\"class\":\"" + cls + "\"");
        if (http != null) sb.append(",\"http_status\":" + http);
        if (nat != null) sb.append(",\"native\":\"" + nat + "\"");
        if (id != 0) sb.append(",\"id\":" + id);
        if (valueSha != null) sb.append(",\"value_sha\":\"" + valueSha + "\"");
        return sb.append("}").toString();
    }

    static String fail(Exception e) {
        String cls = "other";
        if (e instanceof AuthException) cls = "auth";
        else if (e instanceof ForbiddenException) cls = "forbidden";
        else if (e instanceof SecretAlreadyExistsException) cls = "conflict";
        else if (e instanceof SecretNotFoundException || e instanceof NotFoundException) cls = "not_found";
        Integer code = e instanceof KeyorixException ? ((KeyorixException) e).getStatusCode() : null;
        if (cls.equals("other") && code != null && (code == 400 || code == 422)) cls = "validation";
        return out("error", cls, code, e.getClass().getSimpleName(), 0, null, 0);
    }

    public static void main(String[] args) throws Exception {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        System.in.transferTo(buf);
        Map<String, String> q = parse(buf.toString(StandardCharsets.UTF_8));
        KeyorixClient c;
        try {
            c = new KeyorixClient(q.get("server"), q.get("token"), Duration.ofSeconds(30));
        } catch (Exception e) {
            System.out.println(out("error", "other", null, "construct", 0, null, 0));
            return;
        }
        String p = q.getOrDefault("project", ""), en = q.getOrDefault("environment", ""), n = q.getOrDefault("name", "");
        String v = q.getOrDefault("value", ""), d = q.getOrDefault("description", "");
        try {
            switch (q.get("op")) {
                case "create_secret": {
                    Secret s = d.isEmpty() ? c.createSecret(p, en, n, v) : c.createSecret(p, en, n, v, "generic", d);
                    System.out.println(out("ok", null, null, null, s.getId(), null, 0));
                    break;
                }
                case "update_secret": {
                    Secret s = c.updateSecret(p, en, n, v);
                    System.out.println(out("ok", null, null, null, s.getId(), null, 0));
                    break;
                }
                case "get_secret":
                    System.out.println(out("ok", null, null, null, 0, sha(c.getSecretScoped(n, p, en)), 0));
                    break;
                case "delete_secret":
                    c.deleteSecret(p, en, n);
                    System.out.println(out("ok", null, null, null, 0, null, 0));
                    break;
                case "list_secrets": {
                    List<Secret> l = c.listSecretsScoped(p, en);
                    System.out.println(out("ok", null, null, null, 0, null, l.size()));
                    break;
                }
                default:
                    System.out.println(out("absent", null, null, null, 0, null, 0));
            }
        } catch (Exception e) {
            System.out.println(fail(e));
        }
    }
}
