import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.ConnectException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.regex.Pattern;

// Test-only client. Tokens arrive on stdin, never argv, environment or logs.
public class IngressProbe {
    static final HttpClient CLIENT = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();
    static String base;
    static HttpResponse<String> request(String path, String token, boolean forwarded, String sql) throws Exception {
        var builder = HttpRequest.newBuilder(URI.create(base + path)).timeout(Duration.ofSeconds(10))
                .header("X-Trino-User", "runtime-test");
        if (forwarded) {
            builder.header("X-Forwarded-Proto", "https").header("X-Forwarded-Host", "trino")
                    .header("X-Forwarded-Port", "8443").header("X-Forwarded-For", "192.0.2.1");
        }
        if (!token.isEmpty()) builder.header("Authorization", "Bearer " + token);
        if (sql != null) builder.POST(HttpRequest.BodyPublishers.ofString(sql));
        return CLIENT.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }
    public static void main(String[] args) throws Exception {
        int port = Integer.parseInt(args[1]);
        if (args[0].equals("outside")) {
            try (var socket = new Socket()) {
                socket.connect(new InetSocketAddress(args[2], port), 3000);
                throw new AssertionError("outside container reached plaintext listener");
            }
            catch (ConnectException expected) {
                System.out.println("PASS ingress: another container on same network gets connection refused; spoofed headers cannot reach HTTP");
            }
            return;
        }
        base = "http://127.0.0.1:" + port;
        var input = new BufferedReader(new InputStreamReader(System.in));
        String token = input.readLine();
        String bad = input.readLine();
        long deadline = System.nanoTime() + Duration.ofSeconds(180).toNanos();
        while (true) {
            try {
                var info = request("/v1/info", "", false, null);
                if (info.statusCode() == 200 && info.body().contains("\"starting\":false")) break;
            }
            catch (java.io.IOException ignored) {}
            if (System.nanoTime() > deadline) throw new AssertionError("ingress readiness timeout");
            Thread.sleep(1000);
        }
        for (String credential : new String[]{"", bad}) {
            var response = request("/v1/statement", credential, true, "SELECT current_user");
            if (response.statusCode() != 401 || !response.headers().firstValue("WWW-Authenticate").orElse("").startsWith("Bearer"))
                throw new AssertionError("JWT negative expected 401");
        }
        if (request("/v1/statement", token, false, "SELECT current_user").statusCode() != 403)
            throw new AssertionError("unforwarded HTTP must fail closed");
        var result = request("/v1/statement", token, true,
                "SELECT current_user, (SELECT count(*) FROM system.runtime.nodes WHERE state = 'active')");
        boolean data = false;
        while (true) {
            if (result.statusCode() != 200 || result.body().contains("\"error\":")) throw new AssertionError("SQL failed");
            data |= result.body().replaceAll("\\s", "").contains("\"data\":[[\"runtime-test\",1]]");
            var next = Pattern.compile("\"nextUri\":\"([^\"]+)\"").matcher(result.body());
            if (!next.find()) break;
            if (System.nanoTime() > deadline) throw new AssertionError("SQL timeout");
            URI uri = URI.create(next.group(1));
            if (!uri.getScheme().equals("https") || !uri.getAuthority().equals("trino:8443"))
                throw new AssertionError("forwarded origin not preserved");
            result = request(uri.getRawPath() + (uri.getRawQuery() == null ? "" : "?" + uri.getRawQuery()), token, true, null);
        }
        if (!data) throw new AssertionError("missing authenticated SQL / active internal node result");
        System.out.println("PASS ingress: same namespace HTTP; valid JWT SQL + active internal TLS node; missing/bad token 401; unforwarded HTTP 403; forwarded origin");
    }
}
