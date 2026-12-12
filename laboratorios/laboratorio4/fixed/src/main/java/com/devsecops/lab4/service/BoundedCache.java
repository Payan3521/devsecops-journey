package com.devsecops.lab4.service;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Cache acotada con eviccion LRU. La capacidad se fija en el constructor.
 */
public final class BoundedCache {

    private final int maxEntries;
    private final LinkedHashMap<String, String> entries;

    public BoundedCache(int maxEntries) {
        if (maxEntries <= 0) {
            throw new IllegalArgumentException("maxEntries debe ser > 0");
        }
        this.maxEntries = maxEntries;
        this.entries = new LinkedHashMap<>(16, 0.75f, true);
    }

    public synchronized String get(String key) {
        return entries.get(key);
    }

    public synchronized void put(String key, String value) {
        entries.put(key, value);
        if (entries.size() > maxEntries) {
            var eldest = entries.entrySet().iterator();
            eldest.next();
            eldest.remove();
        }
    }

    public synchronized void clear() {
        entries.clear();
    }

    public synchronized int entryCount() {
        return entries.size();
    }

    public synchronized boolean contains(String key) {
        return entries.containsKey(key);
    }

    public synchronized long estimatedBytes() {
        long total = 0;
        for (Map.Entry<String, String> entry : entries.entrySet()) {
            total += entry.getKey().length() * 2L;
            total += entry.getValue().length() * 2L;
            total += 64L;
        }
        return total;
    }

    public int maxEntries() {
        return maxEntries;
    }
}
