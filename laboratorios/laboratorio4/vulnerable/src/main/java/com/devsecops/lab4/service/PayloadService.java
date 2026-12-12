package com.devsecops.lab4.service;

import java.io.IOException;
import java.io.InputStream;

/**
 * H-03: el cuerpo se lee completo en memoria sin limite (CWE-770 / CWE-400).
 */
public final class PayloadService {

    public static final int MAX_BYTES = Integer.MAX_VALUE;

    public int read(InputStream input) throws IOException {
        return input.readAllBytes().length;
    }

    public int maxBytes() {
        return MAX_BYTES;
    }
}
