package com.devsecops.lab4.service;

/**
 * H-05: la espera la decide el usuario y no hay timeout de peticion (CWE-400).
 */
public final class DelayService {

    public static final long MAX_DELAY_MS = Long.MAX_VALUE;

    public void delay(long millis) throws InterruptedException {
        if (millis < 0) {
            throw new IllegalArgumentException("ms no puede ser negativo");
        }
        Thread.sleep(millis);
    }

    public long maxDelayMillis() {
        return MAX_DELAY_MS;
    }
}
