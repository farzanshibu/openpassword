package org.openpassword.jenkins;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Just enough of {@code opw connect serve} (apps/cli/src/commands/connect.ts) for the tests: the token check, POST
 * /v1/secrets, GET /v1/vaults and /v1/health, with the same answers and error shape.
 */
final class MockConnect implements AutoCloseable {

    static final String TOKEN = "opwc_jenkins-test-token";
    private static final ObjectMapper JSON = new ObjectMapper();

    /** reference → value */
    final Map<String, String> secrets = new ConcurrentHashMap<>();
    /** "METHOD /path" of every request */
    final List<String> requests = new CopyOnWriteArrayList<>();
    private final HttpServer server;

    MockConnect() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", this::handle);
        server.start();
    }

    String url() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @Override
    public void close() {
        server.stop(0);
    }

    private void handle(HttpExchange ex) throws IOException {
        try (ex) {
            String method = ex.getRequestMethod();
            String path = ex.getRequestURI().getPath();
            requests.add(method + " " + path);
            if (method.equals("GET") && path.equals("/v1/health")) {
                send(ex, 200, Map.of("status", "ok", "offline", false));
                return;
            }
            if (!("Bearer " + TOKEN).equals(ex.getRequestHeaders().getFirst("Authorization"))) {
                error(ex, 401, "unauthorized", "Unknown or revoked access token.");
                return;
            }
            if (method.equals("GET") && path.equals("/v1/vaults")) {
                send(ex, 200, List.of(Map.of("id", "v1", "name", "CI")));
                return;
            }
            if (method.equals("POST") && path.equals("/v1/secrets")) {
                JsonNode references = JSON.readTree(ex.getRequestBody()).path("references");
                ObjectNode values = JSON.createObjectNode();
                for (Iterator<Map.Entry<String, JsonNode>> it = references.fields(); it.hasNext(); ) {
                    Map.Entry<String, JsonNode> e = it.next();
                    String ref = e.getValue().asText();
                    String value = secrets.get(ref);
                    if (value == null) {
                        String[] parts = ref.substring("opw://".length()).split("/");
                        error(ex, 404, "not_found", e.getKey() + ": No item \"" + (parts.length > 1 ? parts[1] : "?") + "\" in vault \"" + parts[0] + "\".");
                        return;
                    }
                    values.put(e.getKey(), value);
                }
                send(ex, 200, Map.of("values", values));
                return;
            }
            error(ex, 404, "not_found", "Unknown endpoint.");
        }
    }

    private static void error(HttpExchange ex, int status, String code, String message) throws IOException {
        send(ex, status, Map.of("error", Map.of("code", code, "message", message)));
    }

    private static void send(HttpExchange ex, int status, Object body) throws IOException {
        byte[] b = JSON.writeValueAsString(body).getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("content-type", "application/json");
        ex.sendResponseHeaders(status, b.length);
        try (OutputStream out = ex.getResponseBody()) {
            out.write(b);
        }
    }
}
