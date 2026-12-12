package com.devsecops.lab4;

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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HttpEndpointsFixedTest {

    private Lab4Server server;
    private HttpClient client;
    private String base;

    @BeforeEach
    void startServer() throws Exception {
        server = Lab4Server.start(0);
        client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(2))
                .build();
        base = "http://127.0.0.1:" + server.port();
    }

    @AfterEach
    void stopServer() throws Exception {
        server.close();
    }

    @Test
    void statsExposeTheConfiguredLimits() throws Exception {
        HttpResponse<String> stats = get("/api/stats");

        assertEquals(200, stats.statusCode());
        assertTrue(stats.body().contains("\"mode\":\"fixed\""));
        assertTrue(stats.body().contains("\"cacheMaxEntries\":100"));
        assertTrue(stats.body().contains("\"maxKeyLength\":64"));
        assertTrue(stats.body().contains("\"maxOpenStreams\":1"));
        assertTrue(stats.body().contains("\"cpuMaxIterations\":100000"));
        assertTrue(stats.body().contains("\"payloadMaxBytes\":16384"));
        assertTrue(stats.body().contains("\"delayMaxMs\":500"));
        assertTrue(stats.body().contains("\"requestTimeoutMs\":2000"));
    }

    @Test
    void uniqueSearchesRemainBounded() throws Exception {
        for (int i = 0; i < 150; i++) {
            String query = URLEncoder.encode("consulta-" + i, StandardCharsets.UTF_8);
            assertEquals(200, get("/api/search?q=" + query).statusCode());
        }

        HttpResponse<String> stats = get("/api/stats");
        assertTrue(stats.body().contains("\"cacheEntries\":100"), stats.body());
        assertTrue(stats.body().contains("\"cacheEstimatedBytes\":"));
        assertFalse(stats.body().contains("\"cacheEntries\":150"));
    }

    @Test
    void oversizedSearchKeyIsRejected() throws Exception {
        String query = URLEncoder.encode("a".repeat(65), StandardCharsets.UTF_8);

        HttpResponse<String> response = get("/api/search?q=" + query);

        assertEquals(400, response.statusCode());
        assertTrue(response.body().contains("excede"));
    }

    @Test
    void processLimitIsEnforced() throws Exception {
        assertEquals(400, get("/api/process?n=100001").statusCode());
        assertEquals(200, get("/api/process?n=100000").statusCode());
    }

    @Test
    void uploadLimitIsEnforced() throws Exception {
        byte[] tooLarge = new byte[1024 * 1024];
        Arrays.fill(tooLarge, (byte) 'A');

        assertEquals(413, post("/api/upload", tooLarge).statusCode());
        assertEquals(200, post("/api/upload", new byte[10 * 1024]).statusCode());
    }

    @Test
    void exportsDoNotLeakStreams() throws Exception {
        for (int i = 0; i < 20; i++) {
            assertEquals(200, get("/api/export?id=" + i).statusCode());
        }

        assertTrue(get("/api/stats").body().contains("\"openStreams\":0"));
    }

    @Test
    void slowEndpointIsCapped() throws Exception {
        assertEquals(400, get("/api/slow?ms=501").statusCode());
        assertEquals(200, get("/api/slow?ms=10").statusCode());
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
