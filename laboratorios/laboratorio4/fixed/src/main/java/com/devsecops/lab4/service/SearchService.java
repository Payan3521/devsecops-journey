package com.devsecops.lab4.service;

/**
 * H-01 corregido: cache LRU de capacidad fija y clave de longitud maxima.
 */
public final class SearchService {

    public static final int MAX_CACHE_ENTRIES = 100;
    public static final int MAX_KEY_LENGTH = 64;
    private static final int VALUE_PADDING = 1024;

    private final BoundedCache cache = new BoundedCache(MAX_CACHE_ENTRIES);

    public SearchResult search(String query) {
        validate(query);
        String value = cache.get(query);
        boolean cacheHit = value != null;
        if (!cacheHit) {
            value = render(query);
            cache.put(query, value);
        }
        return new SearchResult(
                query,
                preview(value),
                cacheHit,
                cache.entryCount(),
                cache.estimatedBytes());
    }

    private static void validate(String query) {
        if (query == null || query.isBlank()) {
            throw new ValidationException("q es obligatorio");
        }
        if (query.length() > MAX_KEY_LENGTH) {
            throw new ValidationException("q excede el maximo de " + MAX_KEY_LENGTH + " caracteres");
        }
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

    public int cacheEntries() {
        return cache.entryCount();
    }

    public long estimatedBytes() {
        return cache.estimatedBytes();
    }

    public boolean hasBoundedCapacity() {
        return true;
    }

    public static int maxCacheEntries() {
        return MAX_CACHE_ENTRIES;
    }

    public static int maxKeyLength() {
        return MAX_KEY_LENGTH;
    }

    public void resetForTest() {
        cache.clear();
    }

    public record SearchResult(String query, String resultPreview, boolean cacheHit,
                               int cacheEntries, long cacheEstimatedBytes) {
    }
}
