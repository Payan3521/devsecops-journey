package com.devsecops.lab1.service;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/**
 * Limitador de ventana fija por clave (IP). Suficiente para una instancia.
 * En produccion se reemplaza por un almacen distribuido (Redis) o un gateway.
 */
@Service
public class RateLimitService {

    private final int maxPerWindow;
    private final long windowMillis;
    private final Map<String, Window> windows = new ConcurrentHashMap<>();

    public RateLimitService(@Value("${app.rate-limit.max-per-window:30}") int maxPerWindow,
                            @Value("${app.rate-limit.window-seconds:60}") long windowSeconds) {
        this.maxPerWindow = maxPerWindow;
        this.windowMillis = windowSeconds * 1000L;
    }

    public boolean tryAcquire(String key) {
        long now = System.currentTimeMillis();
        Window window = windows.computeIfAbsent(key, ignored -> new Window(now));
        synchronized (window) {
            if (now - window.start >= windowMillis) {
                window.start = now;
                window.count = 0;
            }
            if (window.count >= maxPerWindow) {
                return false;
            }
            window.count++;
            return true;
        }
    }

    private static final class Window {
        private long start;
        private int count;

        private Window(long start) {
            this.start = start;
        }
    }
}
