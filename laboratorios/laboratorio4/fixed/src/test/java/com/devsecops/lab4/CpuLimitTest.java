package com.devsecops.lab4;

import com.devsecops.lab4.service.CpuService;
import com.devsecops.lab4.service.ValidationException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CpuLimitTest {

    @Test
    void workUpToTheLimitIsAccepted() {
        CpuService service = new CpuService();

        assertDoesNotThrow(() -> service.process(CpuService.MAX_ITERATIONS));
        assertTrue(service.hasLimit());
    }

    @Test
    void workAboveTheLimitIsRejected() {
        CpuService service = new CpuService();

        assertThrows(ValidationException.class,
                () -> service.process(CpuService.MAX_ITERATIONS + 1));
        assertThrows(ValidationException.class, () -> service.process(-1));
        assertEquals(100_000, CpuService.MAX_ITERATIONS);
    }
}
