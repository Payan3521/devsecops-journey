package com.devsecops.lab4;

import com.devsecops.lab4.service.ExportService;
import com.devsecops.lab4.service.SearchService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Prueba de los endpoints reales. Usa cantidades pequenas y seguras.
 */
class HttpEndpointsPocTest {

    private Lab4Server server;
    private HttpClient client;
    private String base;

    @BeforeEach
    void startServer() throws Exception {
        SearchService.resetForTest();
        server = Lab4Server.start(0);
        client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(2))
                .build();
        base = "http://127.0.0.1:" + server.port();
    }

    @AfterEach
    void stopServer() throws Exception {
        server.close();
        ExportService.closeAllForTest();
    }

    @Test
    void healthAndStatsExposeUnboundedConfiguration() throws Exception {
        HttpResponse<String> health = get("/health");
        assertEquals(200, health.statusCode());
        assertTrue(health.body().contains("\"mode\":\"vulnerable\""));

        HttpResponse<String> stats = get("/api/stats");
        assertEquals(200, stats.statusCode());
        assertTrue(stats.body().contains("\"cacheMaxEntries\":2147483647"));
        assertTrue(stats.body().contains("\"maxOpenStreams\":2147483647"));
        assertTrue(stats.body().contains("\"payloadMaxBytes\":2147483647"));
    }

    @Test
    void uniqueSearchesGrowTheCache() throws Exception {
        for (int i = 0; i < 50; i++) {
            String query = URLEncoder.encode("consulta-" + i, StandardCharsets.UTF_8);
            HttpResponse<String> response = get("/api/search?q=" + query);
            assertEquals(200, response.statusCode());
        }

        HttpResponse<String> stats = get("/api/stats");
        assertTrue(stats.body().contains("\"cacheEntries\":50"),
                "la cache deberia tener 50 entradas: " + stats.body());
        assertTrue(stats.body().contains("\"cacheEstimatedBytes\":"));
    }

    @Test
    void largeUploadIsAccepted() throws Exception {
        byte[] payload = new byte[1024 * 1024];
        Arrays.fill(payload, (byte) 'A');

        HttpResponse<String> response = post("/api/upload", payload);

        assertEquals(200, response.statusCode());
        assertTrue(response.body().contains("\"bytes\":1048576"));
    }

    @Test
    void processExportAndSlowEndpointsWork() throws Exception {
        assertEquals(200, get("/api/process?n=50000").statusCode());
        assertEquals(200, get("/api/export?id=1").statusCode());
        assertEquals(200, get("/api/slow?ms=5").statusCode());

        HttpResponse<String> stats = get("/api/stats");
        assertTrue(stats.body().contains("\"openStreams\":1"));
    }

    private HttpResponse<String> get(String path) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(base + path))
                .timeout(Duration.ofSeconds(15))
                .GET()
                .build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> post(String path, byte[] body) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(base + path))
                .timeout(Duration.ofSeconds(15))
                .header("Content-Type", "application/octet-stream")
                .POST(HttpRequest.BodyPublishers.ofByteArray(body))
                .build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }
}
