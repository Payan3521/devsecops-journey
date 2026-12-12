package com.devsecops.lab4;

import com.devsecops.lab4.service.CpuService;
import com.devsecops.lab4.service.DelayService;
import com.devsecops.lab4.service.ExportService;
import com.devsecops.lab4.service.PayloadService;
import com.devsecops.lab4.service.PayloadTooLargeException;
import com.devsecops.lab4.service.SearchService;
import com.devsecops.lab4.service.ValidationException;
import com.devsecops.lab4.web.Json;
import com.devsecops.lab4.web.QueryParams;
import com.devsecops.lab4.web.RequestGuard;
import com.devsecops.lab4.web.RequestTimeoutException;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.lang.management.ManagementFactory;
import java.lang.management.MemoryUsage;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Servidor HTTP minimo del Laboratorio 4 (version corregida).
 */
public final class Lab4Server implements AutoCloseable {

    private static final int HTTP_THREADS = 8;
    private static final int GUARD_THREADS = 8;
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(2);

    private final HttpServer server;
    private final ExecutorService httpExecutor;
    private final RequestGuard guard = new RequestGuard(GUARD_THREADS);
    private final SearchService search = new SearchService();
    private final CpuService cpu = new CpuService();
    private final PayloadService payload = new PayloadService();
    private final DelayService delay = new DelayService();
    private final ExportService export;

    private Lab4Server(int port) throws IOException {
        export = new ExportService();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        httpExecutor = Executors.newFixedThreadPool(HTTP_THREADS, runnable -> {
            Thread thread = new Thread(runnable, "lab4-fixed-http");
            thread.setDaemon(true);
            return thread;
        });
        server.setExecutor(httpExecutor);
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
            ApiResponse response = guard.call(REQUEST_TIMEOUT, () -> route(exchange));
            send(exchange, response.status(), response.body());
        } catch (RequestTimeoutException ex) {
            send(exchange, 504, Json.error("Tiempo de espera agotado"));
        } catch (PayloadTooLargeException ex) {
            send(exchange, 413, Json.error(ex.getMessage()));
        } catch (ValidationException ex) {
            send(exchange, 400, Json.error(ex.getMessage()));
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
            case "/health" -> ok(Json.object("status", "ok", "mode", "fixed"));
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
                long declared = declaredContentLength(exchange);
                int bytes = payload.read(exchange.getRequestBody(), declared);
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

    private static long declaredContentLength(HttpExchange exchange) {
        String header = exchange.getRequestHeaders().getFirst("Content-Length");
        if (header == null) {
            return -1;
        }
        return Long.parseLong(header);
    }

    private String stats() {
        MemoryUsage heap = ManagementFactory.getMemoryMXBean().getHeapMemoryUsage();
        return Json.object(
                "mode", "fixed",
                "cacheEntries", search.cacheEntries(),
                "cacheEstimatedBytes", search.estimatedBytes(),
                "cacheMaxEntries", SearchService.maxCacheEntries(),
                "maxKeyLength", SearchService.maxKeyLength(),
                "openStreams", export.openStreams(),
                "maxOpenStreams", ExportService.maxOpenStreams(),
                "cpuMaxIterations", CpuService.MAX_ITERATIONS,
                "payloadMaxBytes", PayloadService.MAX_BYTES,
                "delayMaxMs", DelayService.MAX_DELAY_MS,
                "requestTimeoutMs", REQUEST_TIMEOUT.toMillis(),
                "httpThreads", HTTP_THREADS,
                "guardThreads", guard.maxConcurrent(),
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
        httpExecutor.shutdownNow();
        guard.close();
        export.close();
    }

    private record ApiResponse(int status, String body) {
    }
}
