package com.devsecops.lab4.service;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * H-02 corregido: tope de iteraciones para el trabajo de CPU.
 */
public final class CpuService {

    public static final int MAX_ITERATIONS = 100_000;

    public long process(int iterations) {
        if (iterations < 0) {
            throw new ValidationException("n no puede ser negativo");
        }
        if (iterations > MAX_ITERATIONS) {
            throw new ValidationException("n excede el maximo de " + MAX_ITERATIONS);
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] seed = new byte[64];
            long accumulator = 0;
            for (int i = 0; i < iterations; i++) {
                seed[0] = (byte) i;
                seed[1] = (byte) (i >>> 8);
                digest.update(seed);
                byte[] result = digest.digest();
                accumulator += result[0] & 0xff;
            }
            return accumulator;
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 no disponible", ex);
        }
    }

    public boolean hasLimit() {
        return true;
    }
}
