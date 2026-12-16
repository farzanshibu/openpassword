package org.openpassword.jenkins;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.AbortException;
import hudson.ProxyConfiguration;
import hudson.util.Secret;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * A client for the OpenPassword Connect server ({@code opw connect serve}, docs/connect.md).
 *
 * <p>It does no cryptography: Connect signs in with a service account, decrypts on the machine it runs on and answers
 * with plaintext JSON. Whoever can read the traffic, or holds the access token, can read the secrets, so plain HTTP is
 * refused for anything but loopback unless the credentials allow it. The same rules as the Go and Python clients.
 */
final class ConnectClient {

    static final String TOKEN_PREFIX = "opwc_";
    static final String SERVICE_ACCOUNT_PREFIX = "opw_sa_";
    private static final Pattern ID_TOKEN = Pattern.compile("^eyJ[A-Za-z0-9_-]*\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$");
    private static final Pattern IPV4 = Pattern.compile("^\\d{1,3}(\\.\\d{1,3}){3}$");
    private static final int MAX_RESPONSE = 32 << 20;
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(10);
    // the first request after Connect starts may have to sign in and sync
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(90);
    private static final ObjectMapper JSON = new ObjectMapper();

    /** An answer from Connect other than success, or no answer. The message never contains a secret value. */
    static final class Failure extends AbortException {
        private static final long serialVersionUID = 1L;
        /** HTTP status; 0 when there was no answer */
        final int status;
        /** Connect's error code ("unauthorized", "not_found", ...); empty when the answer wasn't Connect's */
        final String code;

        Failure(int status, String code, String message) {
            super(message);
            this.status = status;
            this.code = code;
        }
    }

    private final String base;
    private final Secret token;
    private final HttpClient http;

    ConnectClient(@CheckForNull String url, @CheckForNull Secret token, boolean allowPlainHttp) throws Failure {
        URI uri = parseUrl(url, allowPlainHttp);
        String problem = tokenProblem(token);
        if (problem != null) {
            throw new Failure(0, "", problem);
        }
        String s = uri.toString();
        this.base = s.endsWith("/") ? s.substring(0, s.length() - 1) : s;
        this.token = token;
        HttpClient.Builder b;
        if ("https".equals(uri.getScheme())) {
            // Jenkins' proxy settings, including the hosts they exclude
            b = ProxyConfiguration.newHttpClientBuilder();
        } else {
            // a proxy would see a plain HTTP request whole, token and secrets included
            b = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY);
        }
        this.http = b.connectTimeout(CONNECT_TIMEOUT).followRedirects(HttpClient.Redirect.NEVER).build();
    }

    static ConnectClient of(@NonNull OpenPasswordConnectCredentials c) throws Failure {
        return new ConnectClient(c.getUrl(), c.getToken(), c.isAllowPlainHttp());
    }

    /** The server URL, or a {@link Failure} saying what is wrong with it. */
    static URI parseUrl(@CheckForNull String url, boolean allowPlainHttp) throws Failure {
        String u = url == null ? "" : url.trim();
        if (u.isEmpty()) {
            throw new Failure(0, "", "Enter the Connect server's URL, such as http://127.0.0.1:8484.");
        }
        URI uri;
        try {
            uri = new URI(u);
        } catch (URISyntaxException e) {
            throw new Failure(0, "", "The Connect server URL must look like http(s)://host[:port].");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!(scheme.equals("http") || scheme.equals("https")) || uri.getHost() == null) {
            throw new Failure(0, "", "The Connect server URL must look like http(s)://host[:port].");
        }
        if (uri.getRawUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null) {
            throw new Failure(0, "", "The Connect server URL can't have credentials, a query or a fragment.");
        }
        if (scheme.equals("http") && !allowPlainHttp && !isLoopback(uri.getHost())) {
            throw new Failure(0, "", "Refusing to send the token to " + uri.getHost() + " over plain HTTP. Use https, or allow plain"
                    + " HTTP in the credentials on a network you trust (such as a private container network).");
        }
        return uri;
    }

    static boolean isLoopback(String host) {
        String h = host.startsWith("[") && host.endsWith("]") ? host.substring(1, host.length() - 1) : host;
        if (h.equalsIgnoreCase("localhost")) {
            return true;
        }
        // literal addresses only: a name is never looked up here
        if (!IPV4.matcher(h).matches() && !h.contains(":")) {
            return false;
        }
        try {
            return InetAddress.getByName(h).isLoopbackAddress();
        } catch (IOException e) {
            return false;
        }
    }

    /** What is wrong with a token, or null. */
    @CheckForNull
    static String tokenProblem(@CheckForNull Secret token) {
        String t = token == null ? "" : token.getPlainText().trim();
        if (t.isEmpty()) {
            return "Enter a Connect access token (opwc_…, from `opw connect token create`).";
        }
        if (t.startsWith(SERVICE_ACCOUNT_PREFIX)) {
            return "That is a service account token (opw_sa_…): it stays with `opw connect serve`. Enter a Connect access"
                    + " token (opwc_…, from `opw connect token create`).";
        }
        boolean access = t.startsWith(TOKEN_PREFIX) && t.chars().noneMatch(Character::isWhitespace);
        if (!access && !ID_TOKEN.matcher(t).matches()) {
            return "Expected a Connect access token (opwc_…, from `opw connect token create`).";
        }
        return null;
    }

    String getUrl() {
        return base;
    }

    /**
     * Resolves {@code opw://} references with one request: the result has the same keys, in the same order. It fails as a
     * whole when one of them can't be resolved; Connect's message then starts with that key.
     */
    @NonNull
    Map<String, String> resolve(@NonNull Map<String, String> references) throws IOException, InterruptedException {
        Map<String, String> out = new LinkedHashMap<>();
        if (references.isEmpty()) {
            return out;
        }
        JsonNode values = call("POST", "/v1/secrets", Map.of("references", references), true).path("values");
        for (String k : references.keySet()) {
            JsonNode v = values.get(k);
            if (v == null || !v.isTextual()) {
                throw new Failure(200, "", "The Connect server's answer has no value for " + k + ".");
            }
            out.put(k, v.textValue());
        }
        return out;
    }

    /** GET /v1/health: whether a Connect server answers at all. Sends no token. */
    boolean healthy() throws IOException, InterruptedException {
        return "ok".equals(call("GET", "/v1/health", null, false).path("status").asText());
    }

    /** The names of the vaults the token may use. */
    @NonNull
    List<String> vaults() throws IOException, InterruptedException {
        List<String> names = new ArrayList<>();
        for (JsonNode v : call("GET", "/v1/vaults", null, true)) {
            names.add(v.path("name").asText(v.path("id").asText("?")));
        }
        return names;
    }

    private JsonNode call(String method, String path, Object body, boolean auth) throws IOException, InterruptedException {
        HttpRequest.Builder r = HttpRequest.newBuilder(URI.create(base + path))
                .timeout(REQUEST_TIMEOUT)
                .header("Accept", "application/json")
                .header("User-Agent", "openpassword-jenkins");
        if (auth) {
            r.header("Authorization", "Bearer " + token.getPlainText().trim());
        }
        if (body != null) {
            r.header("Content-Type", "application/json").method(method, HttpRequest.BodyPublishers.ofByteArray(JSON.writeValueAsBytes(body)));
        } else {
            r.method(method, HttpRequest.BodyPublishers.noBody());
        }
        HttpResponse<InputStream> res;
        try {
            res = http.send(r.build(), HttpResponse.BodyHandlers.ofInputStream());
        } catch (HttpTimeoutException e) {
            throw new Failure(0, "", "The Connect server at " + base + " didn't answer in time.");
        } catch (IOException e) {
            throw new Failure(0, "", "Can't reach the Connect server at " + base + " (" + e.getClass().getSimpleName()
                    + (e.getMessage() != null ? ": " + e.getMessage() : "") + "). Is `opw connect serve` running, and reachable from"
                    + " the Jenkins controller?");
        }
        byte[] data;
        try (InputStream in = res.body()) {
            data = in.readNBytes(MAX_RESPONSE + 1);
        }
        if (data.length > MAX_RESPONSE) {
            throw new Failure(res.statusCode(), "", "The Connect server's answer is too large.");
        }
        int status = res.statusCode();
        if (status < 200 || status > 299) {
            try {
                JsonNode error = JSON.readTree(data).path("error");
                if (error.path("code").isTextual()) {
                    String code = error.path("code").asText();
                    throw new Failure(status, code, error.path("message").asText(code) + " (HTTP " + status + ", " + code + ")");
                }
            } catch (JsonProcessingException e) {
                // not ours: below
            }
            // don't repeat an arbitrary body in a message that ends up in a build log
            throw new Failure(status, "", "HTTP " + status + " from " + base + ", which isn't an answer from opw connect: check the URL.");
        }
        try {
            return JSON.readTree(data);
        } catch (JsonProcessingException e) {
            throw new Failure(status, "", "The answer from " + base + " isn't the JSON opw connect sends: check the URL.");
        }
    }
}
