package com.devsecops.lab4;

import com.devsecops.lab4.service.CpuService;
import com.devsecops.lab4.service.DelayService;
import com.devsecops.lab4.service.ExportService;
import com.devsecops.lab4.service.PayloadService;
import com.devsecops.lab4.service.SearchService;
import com.devsecops.lab4.web.Json;
import com.devsecops.lab4.web.QueryParams;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.lang.management.ManagementFactory;
import java.lang.management.MemoryUsage;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Servidor HTTP minimo del Laboratorio 4 (version vulnerable).
 * No usa Spring: solo el JDK, para que mvn test sea rapido.
 */
public final class Lab4Server implements AutoCloseable {

    private final HttpServer server;
    private final ExecutorService executor;
    private final SearchService search = new SearchService();
    private final CpuService cpu = new CpuService();
    private final PayloadService payload = new PayloadService();
    private final DelayService delay = new DelayService();
    private final ExportService export;

    private Lab4Server(int port) throws IOException {
        export = new ExportService();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        // H-05: pool de hilos sin limite.
        executor = Executors.newCachedThreadPool(runnable -> {
            Thread thread = new Thread(runnable, "lab4-vuln-http");
            thread.setDaemon(true);
            return thread;
        });
        server.setExecutor(executor);
        server.createContext("/", this::handle);
    }

    public static Lab4Server start(int port) throws IOException {
        Lab4Server lab = new Lab4Server(port);
        lab.server.start();
        return lab;
    }

    public int port() {
        return server.getAddress().getPort();
    }

    private void handle(HttpExchange exchange) throws IOException {
        try {
            ApiResponse response = route(exchange);
            send(exchange, response.status(), response.body());
        } catch (IllegalArgumentException ex) {
            send(exchange, 400, Json.error(ex.getMessage()));
        } catch (Exception ex) {
            send(exchange, 500, Json.error("Error interno"));
        } finally {
            exchange.close();
        }
    }

    private ApiResponse route(HttpExchange exchange) throws Exception {
        String path = exchange.getRequestURI().getPath();
        Map<String, String> params = QueryParams.parse(exchange.getRequestURI().getRawQuery());

        return switch (path) {
            case "/health" -> ok(Json.object("status", "ok", "mode", "vulnerable"));
            case "/api/stats" -> ok(stats());
            case "/api/search" -> {
                String query = QueryParams.required(params, "q");
                SearchService.SearchResult result = search.search(query);
                yield ok(Json.object(
                        "cacheHit", result.cacheHit(),
                        "cacheEntries", result.cacheEntries(),
                        "cacheEstimatedBytes", result.cacheEstimatedBytes(),
                        "resultPreview", result.resultPreview()));
            }
            case "/api/process" -> {
                int iterations = QueryParams.intValue(params, "n");
                long checksum = cpu.process(iterations);
                yield ok(Json.object("iterations", iterations, "checksum", checksum));
            }
            case "/api/upload" -> {
                int bytes = payload.read(exchange.getRequestBody());
                yield ok(Json.object("bytes", bytes));
            }
            case "/api/export" -> {
                String id = params.getOrDefault("id", "anon");
                String data = export.export(id);
                yield ok(Json.object("id", id, "bytes", data.length()));
            }
            case "/api/slow" -> {
                long millis = QueryParams.longValue(params, "ms");
                delay.delay(millis);
                yield ok(Json.object("sleptMs", millis));
            }
            default -> new ApiResponse(404, Json.error("No encontrado"));
        };
    }

    private String stats() {
        MemoryUsage heap = ManagementFactory.getMemoryMXBean().getHeapMemoryUsage();
        return Json.object(
                "mode", "vulnerable",
                "cacheEntries", SearchService.cacheEntries(),
                "cacheEstimatedBytes", SearchService.estimatedBytes(),
                "cacheMaxEntries", SearchService.maxCacheEntries(),
                "maxKeyLength", SearchService.maxKeyLength(),
                "openStreams", ExportService.openStreams(),
                "maxOpenStreams", ExportService.maxOpenStreams(),
                "cpuMaxIterations", CpuService.MAX_ITERATIONS,
                "payloadMaxBytes", PayloadService.MAX_BYTES,
                "delayMaxMs", DelayService.MAX_DELAY_MS,
                "heapUsedBytes", heap.getUsed(),
                "heapMaxBytes", heap.getMax(),
                "threadCount", ManagementFactory.getThreadMXBean().getThreadCount());
    }

    private static ApiResponse ok(String body) {
        return new ApiResponse(200, body);
    }

    private static void send(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream output = exchange.getResponseBody()) {
            output.write(bytes);
        }
    }

    @Override
    public void close() throws IOException {
        server.stop(0);
        executor.shutdownNow();
        export.close();
    }

    private record ApiResponse(int status, String body) {
    }
}
