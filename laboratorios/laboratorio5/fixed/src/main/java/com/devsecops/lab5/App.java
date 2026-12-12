package com.devsecops.lab5;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;

/**
 * Versión corregida de la mini API del Laboratorio 5.
 *
 * Los secretos se leen del entorno, las respuestas incluyen cabeceras de
 * seguridad, la entrada se escapa, los errores no filtran detalles internos y
 * los endpoints sensibles requieren autorización.
 */
public final class App {

    private App() {
    }

    public static void main(String[] args) throws Exception {
        Map<String, String> opts = parseArgs(args);
        if (opts.containsKey("self-test")) {
            selfTest();
            return;
        }

        int port = Integer.parseInt(opts.getOrDefault("port", "8080"));
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        server.createContext("/", App::route);
        server.setExecutor(Executors.newCachedThreadPool());
        server.start();
        System.out.println("APP_READY http://127.0.0.1:" + port);
        new CountDownLatch(1).await();
    }

    private static void route(HttpExchange exchange) throws IOException {
        String path = exchange.getRequestURI().getPath();
        switch (path) {
            case "/" -> send(exchange, 200, "text/html; charset=utf-8", index());
            case "/health" -> send(exchange, 200, "application/json", "{\"status\":\"ok\"}");
            case "/search" -> search(exchange);
            case "/error" -> triggerError(exchange);
            case "/admin" -> admin(exchange);
            default -> send(exchange, 404, "application/json", "{\"error\":\"not_found\"}");
        }
    }

    private static void search(HttpExchange exchange) throws IOException {
        String term = queryParams(exchange.getRequestURI().getRawQuery()).getOrDefault("q", "");
        if (term.length() > 100) {
            send(exchange, 400, "application/json", "{\"error\":\"invalid_query\"}");
            return;
        }

        // Consulta parametrizada: la entrada nunca se concatena en el SQL.
        String sql = "SELECT id, name FROM products WHERE name = ?";

        // La salida se escapa antes de incluirla en HTML.
        String html = "<!doctype html><html><body><h1>Buscador</h1>"
                + "<p>Resultados para: " + escapeHtml(term) + "</p>"
                + "<pre>" + escapeHtml(sql) + "</pre></body></html>";
        send(exchange, 200, "text/html; charset=utf-8", html);
    }

    private static void triggerError(HttpExchange exchange) throws IOException {
        try {
            throw new IllegalStateException("fallo interno simulado");
        } catch (RuntimeException e) {
            // Solo se registra la clase del error; no se devuelve la traza.
            System.err.println("ERROR " + e.getClass().getName());
            send(exchange, 500, "application/json", "{\"error\":\"internal_error\"}");
        }
    }

    private static void admin(HttpExchange exchange) throws IOException {
        String auth = exchange.getRequestHeaders().getFirst("Authorization");
        if (auth == null || !auth.startsWith("Bearer ")) {
            send(exchange, 401, "application/json", "{\"error\":\"unauthorized\"}");
            return;
        }

        String expected = System.getenv("ADMIN_TOKEN");
        byte[] provided = auth.substring("Bearer ".length()).getBytes(StandardCharsets.UTF_8);
        if (expected == null || expected.isBlank()
                || !MessageDigest.isEqual(provided, expected.getBytes(StandardCharsets.UTF_8))) {
            send(exchange, 401, "application/json", "{\"error\":\"unauthorized\"}");
            return;
        }
        send(exchange, 200, "text/html; charset=utf-8",
                "<h1>Panel de administración</h1><p>Acceso autorizado.</p>");
    }

    private static String index() {
        return "<!doctype html><html><body><h1>Lab 5 fixed</h1>"
                + "<ul><li><a href=\"/health\">/health</a></li>"
                + "<li><a href=\"/search?q=test\">/search</a></li>"
                + "<li><a href=\"/error\">/error</a></li></ul></body></html>";
    }

    private static void send(HttpExchange exchange, int status, String contentType, String body)
            throws IOException {
        byte[] payload = body.getBytes(StandardCharsets.UTF_8);
        Headers headers = exchange.getResponseHeaders();
        headers.set("Content-Type", contentType);
        headers.set("X-Content-Type-Options", "nosniff");
        headers.set("X-Frame-Options", "DENY");
        headers.set("Content-Security-Policy",
                "default-src 'none'; frame-ancestors 'none'; base-uri 'none'");
        headers.set("Referrer-Policy", "no-referrer");
        headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
        headers.set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(status, payload.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(payload);
        }
    }

    private static Map<String, String> queryParams(String rawQuery) {
        Map<String, String> params = new HashMap<>();
        if (rawQuery == null || rawQuery.isBlank()) {
            return params;
        }
        for (String pair : rawQuery.split("&")) {
            String[] parts = pair.split("=", 2);
            String key = URLDecoder.decode(parts[0], StandardCharsets.UTF_8);
            String value = parts.length > 1
                    ? URLDecoder.decode(parts[1], StandardCharsets.UTF_8)
                    : "";
            params.put(key, value);
        }
        return params;
    }

    private static String escapeHtml(String value) {
        return value
                .replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#x27;");
    }

    // Secreto leído del entorno; nunca se escribe en el repositorio.
    @SuppressWarnings("unused")
    private static String apiToken() {
        return System.getenv("API_TOKEN");
    }

    // Generador criptográficamente seguro en lugar de java.util.Random.
    @SuppressWarnings("unused")
    private static String sessionId() {
        return Long.toHexString(new SecureRandom().nextLong());
    }

    private static void selfTest() {
        String escaped = escapeHtml("<script>alert(1)</script>");
        if (escaped.contains("<script>") || !escaped.contains("&lt;script&gt;")) {
            throw new IllegalStateException("el escapado HTML falló");
        }
        System.out.println("SELF_TEST_OK");
    }

    private static Map<String, String> parseArgs(String[] args) {
        Map<String, String> opts = new HashMap<>();
        for (int i = 0; i < args.length; i++) {
            if ("--self-test".equals(args[i])) {
                opts.put("self-test", "true");
            } else if (args[i].startsWith("--port=")) {
                opts.put("port", args[i].substring("--port=".length()));
            } else if ("--port".equals(args[i]) && i + 1 < args.length) {
                opts.put("port", args[++i]);
            }
        }
        return opts;
    }
}
