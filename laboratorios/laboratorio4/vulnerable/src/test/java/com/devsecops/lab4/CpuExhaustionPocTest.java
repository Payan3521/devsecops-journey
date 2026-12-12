package com.devsecops.lab4;

import com.devsecops.lab4.service.CpuService;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * PoC seguro: 200.000 iteraciones se ejecutan sin rechazo. El script de carga
 * permite subir el valor de forma configurable y controlada.
 */
class CpuExhaustionPocTest {

    @Test
    void acceptsWorkAboveTheFixedLimit() {
        CpuService service = new CpuService();

        long checksum = service.process(200_000);

        assertTrue(checksum >= 0);
        assertFalse(service.hasLimit());
        assertEquals(Integer.MAX_VALUE, CpuService.MAX_ITERATIONS);
    }
}
