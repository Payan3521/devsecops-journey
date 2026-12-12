package com.devsecops.lab4.service;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * H-02: trabajo de CPU elegido por el usuario, sin tope (CWE-400).
 */
public final class CpuService {

    /** En la version vulnerable no hay un maximo practico. */
    public static final int MAX_ITERATIONS = Integer.MAX_VALUE;

    public long process(int iterations) {
        if (iterations < 0) {
            throw new IllegalArgumentException("n no puede ser negativo");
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
        return false;
    }
}
