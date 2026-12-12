package com.devsecops.lab4.service;

import java.util.HashMap;
import java.util.Map;

/**
 * H-01: cache estatica sin limite. La clave la controla el usuario y nunca se
 * libera memoria (CWE-770 / CWE-400 / CWE-401).
 */
public final class SearchService {

    private static final Map<String, String> CACHE = new HashMap<>();
    private static final int VALUE_PADDING = 1024;

    public SearchResult search(String query) {
        if (query == null || query.isEmpty()) {
            throw new IllegalArgumentException("q es obligatorio");
        }
        String value = CACHE.get(query);
        boolean cacheHit = value != null;
        if (!cacheHit) {
            value = render(query);
            CACHE.put(query, value);
        }
        return new SearchResult(
                query,
                preview(value),
                cacheHit,
                CACHE.size(),
                estimatedBytes());
    }

    private static String render(String query) {
        StringBuilder sb = new StringBuilder(VALUE_PADDING + query.length());
        sb.append("Resultado para: ").append(query).append('\n');
        while (sb.length() < VALUE_PADDING) {
            sb.append('x');
        }
        return sb.toString();
    }

    private static String preview(String value) {
        int limit = Math.min(80, value.length());
        return value.substring(0, limit);
    }

    public static int cacheEntries() {
        return CACHE.size();
    }

    public static long estimatedBytes() {
        long total = 0;
        for (Map.Entry<String, String> entry : CACHE.entrySet()) {
            total += entry.getKey().length() * 2L;
            total += entry.getValue().length() * 2L;
            total += 64L;
        }
        return total;
    }

    public static boolean hasBoundedCapacity() {
        return false;
    }

    public static int maxCacheEntries() {
        return Integer.MAX_VALUE;
    }

    public static int maxKeyLength() {
        return Integer.MAX_VALUE;
    }

    public static void resetForTest() {
        CACHE.clear();
    }

    public record SearchResult(String query, String resultPreview, boolean cacheHit,
                               int cacheEntries, long cacheEstimatedBytes) {
    }
}
