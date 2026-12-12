package com.devsecops.lab4.service;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * H-04 corregido: try-with-resources cierra el descriptor al terminar.
 */
public final class ExportService implements AutoCloseable {

    public static final int MAX_OPEN_STREAMS = 1;

    private final AtomicInteger openStreams = new AtomicInteger();
    private final Path dataFile;

    public ExportService() throws IOException {
        dataFile = Files.createTempFile("lab4-export-", ".csv");
        Files.writeString(dataFile, "id,valor\n1,alpha\n2,beta\n3,gamma\n");
    }

    public String export(String id) throws IOException {
        openStreams.incrementAndGet();
        try (InputStream input = Files.newInputStream(dataFile)) {
            byte[] bytes = input.readAllBytes();
            return id + ":" + new String(bytes, StandardCharsets.UTF_8).trim();
        } finally {
            openStreams.decrementAndGet();
        }
    }

    public int openStreams() {
        return openStreams.get();
    }

    public static int maxOpenStreams() {
        return MAX_OPEN_STREAMS;
    }

    @Override
    public void close() throws IOException {
        Files.deleteIfExists(dataFile);
    }
}
