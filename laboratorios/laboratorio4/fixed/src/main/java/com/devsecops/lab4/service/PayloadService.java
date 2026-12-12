package com.devsecops.lab4.service;

import java.io.IOException;
import java.io.InputStream;

/**
 * H-03 corregido: lectura acotada, incluso si Content-Length miente.
 */
public final class PayloadService {

    public static final int MAX_BYTES = 16 * 1024;

    public int read(InputStream input, long declaredLength) throws IOException {
        if (declaredLength > MAX_BYTES) {
            throw new PayloadTooLargeException("cuerpo excede el maximo de " + MAX_BYTES + " bytes");
        }
        byte[] buffer = new byte[4096];
        int total = 0;
        int read;
        while ((read = input.read(buffer)) != -1) {
            total += read;
            if (total > MAX_BYTES) {
                throw new PayloadTooLargeException("cuerpo excede el maximo de " + MAX_BYTES + " bytes");
            }
        }
        return total;
    }

    public int maxBytes() {
        return MAX_BYTES;
    }
}
