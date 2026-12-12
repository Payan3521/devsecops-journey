package com.devsecops.lab4.service;

import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * H-04: cada exportacion abre un FileInputStream y lo guarda sin cerrarlo.
 * El descriptor y la memoria asociada no se liberan (CWE-772 / CWE-401).
 */
public final class ExportService implements AutoCloseable {

    private static final List<InputStream> OPEN_STREAMS = new ArrayList<>();

    private final Path dataFile;

    public ExportService() throws IOException {
        dataFile = Files.createTempFile("lab4-export-", ".csv");
        Files.writeString(dataFile, "id,valor\n1,alpha\n2,beta\n3,gamma\n");
    }

    public String export(String id) throws IOException {
        FileInputStream input = new FileInputStream(dataFile.toFile());
        synchronized (OPEN_STREAMS) {
            OPEN_STREAMS.add(input); // nunca se cierra
        }
        byte[] bytes = input.readAllBytes();
        return id + ":" + new String(bytes, StandardCharsets.UTF_8).trim();
    }

    public static int openStreams() {
        synchronized (OPEN_STREAMS) {
            return OPEN_STREAMS.size();
        }
    }

    public static void closeAllForTest() {
        synchronized (OPEN_STREAMS) {
            for (InputStream input : OPEN_STREAMS) {
                try {
                    input.close();
                } catch (IOException ignored) {
                    // limpieza de la prueba
                }
            }
            OPEN_STREAMS.clear();
        }
    }

    public static int maxOpenStreams() {
        return Integer.MAX_VALUE;
    }

    @Override
    public void close() throws IOException {
        closeAllForTest();
        Files.deleteIfExists(dataFile);
    }
}
