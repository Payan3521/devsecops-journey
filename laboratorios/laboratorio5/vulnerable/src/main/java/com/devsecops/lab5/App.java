package com.devsecops.lab5;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;

/**
 * Mini API HTTP intencionalmente vulnerable del Laboratorio 5.
 *
 * No usar en producción. Los defectos son deliberados para que el pipeline
 * (SAST, DAST, secret scanning, SCA e IaC) tenga algo que detectar.
 */
public final class App {

    // Secreto hardcodeado a propósito: el escáner de secretos debe encontrarlo.
    private static final String API_TOKEN = "ghp_FAKE1234567890abcdefghijklmnopqrstuv";
    private static final String DB_PASSWORD = "SuperSecret123!";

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
            case "/admin" -> send(exchange, 200, "text/html; charset=utf-8",
                    "<h1>Panel de administración</h1><p>Sin autenticación.</p>");
            case "/debug" -> send(exchange, 200, "text/plain; charset=utf-8",
                    "API_TOKEN=" + API_TOKEN + "\nDB_PASSWORD=" + DB_PASSWORD + "\n");
            default -> send(exchange, 404, "text/plain; charset=utf-8", "not found");
        }
    }

    private static void search(HttpExchange exchange) throws IOException {
        String term = queryParams(exchange.getRequestURI().getRawQuery()).getOrDefault("q", "");

        // SAST: concatenación de entrada del usuario en una consulta SQL.
        String sql = "SELECT id, name FROM products WHERE name = '" + term + "'";

        // DAST: la entrada se refleja sin escapar (XSS reflejado).
        String html = "<!doctype html><html><body><h1>Buscador</h1>"
                + "<p>Resultados para: " + term + "</p>"
                + "<pre>" + sql + "</pre></body></html>";
        send(exchange, 200, "text/html; charset=utf-8", html);
    }

    private static void triggerError(HttpExchange exchange) throws IOException {
        try {
            throw new IllegalStateException(
                    "Falló la conexión a jdbc:postgresql://db:5432/app password=" + DB_PASSWORD);
        } catch (RuntimeException e) {
            // DAST/SAST: traza y detalles internos expuestos al cliente.
            StringWriter buffer = new StringWriter();
            e.printStackTrace(new PrintWriter(buffer));
            send(exchange, 500, "text/plain; charset=utf-8", buffer.toString());
        }
    }

    private static String index() {
        return "<!doctype html><html><body><h1>Lab 5 vulnerable</h1>"
                + "<ul><li><a href=\"/health\">/health</a></li>"
                + "<li><a href=\"/search?q=test\">/search</a></li>"
                + "<li><a href=\"/error\">/error</a></li>"
                + "<li><a href=\"/admin\">/admin</a></li>"
                + "<li><a href=\"/debug\">/debug</a></li></ul></body></html>";
    }

    private static void send(HttpExchange exchange, int status, String contentType, String body)
            throws IOException {
        byte[] payload = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", contentType);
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

    // SAST: comando construido con entrada no validada.
    @SuppressWarnings("unused")
    private static String ping(String host) throws IOException, InterruptedException {
        Process process = Runtime.getRuntime().exec("ping -c 1 " + host);
        return "exit=" + process.waitFor();
    }

    // SAST: generador pseudoaleatorio no criptográfico.
    @SuppressWarnings("unused")
    private static String sessionId() {
        return Long.toHexString(new Random().nextLong());
    }

    private static void selfTest() {
        if (!"ok".equalsIgnoreCase("OK")) {
            throw new IllegalStateException("autotest falló");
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
