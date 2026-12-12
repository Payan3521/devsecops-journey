package com.devsecops.lab4.service;

/**
 * H-05 corregido: espera maxima de 500 ms y timeout global de peticion.
 */
public final class DelayService {

    public static final long MAX_DELAY_MS = 500;

    public void delay(long millis) throws InterruptedException {
        if (millis < 0) {
            throw new ValidationException("ms no puede ser negativo");
        }
        if (millis > MAX_DELAY_MS) {
            throw new ValidationException("ms excede el maximo de " + MAX_DELAY_MS);
        }
        Thread.sleep(millis);
    }

    public long maxDelayMillis() {
        return MAX_DELAY_MS;
    }
}
