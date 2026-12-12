package com.devsecops.lab4;

import com.devsecops.lab4.service.PayloadService;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * PoC seguro: 2 MB en memoria demuestran que no hay limite de cuerpo.
 */
class PayloadSizePocTest {

    @Test
    void acceptsBodyLargerThanTheFixedLimit() throws Exception {
        byte[] payload = new byte[2 * 1024 * 1024];
        Arrays.fill(payload, (byte) 'A');

        int bytes = new PayloadService().read(new ByteArrayInputStream(payload));

        assertEquals(payload.length, bytes);
        assertEquals(Integer.MAX_VALUE, PayloadService.MAX_BYTES);
    }
}
