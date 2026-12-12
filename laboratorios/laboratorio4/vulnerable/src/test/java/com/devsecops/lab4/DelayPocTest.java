package com.devsecops.lab4;

import com.devsecops.lab4.service.DelayService;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * PoC: la espera no tiene tope practico. La prueba usa 10 ms para no frenar
 * la suite; el limite real se documenta con MAX_DELAY_MS.
 */
class DelayPocTest {

    @Test
    void acceptsDelayWithoutPracticalLimit() {
        DelayService service = new DelayService();

        assertDoesNotThrow(() -> service.delay(10));
        assertEquals(Long.MAX_VALUE, service.maxDelayMillis());
        assertEquals(Long.MAX_VALUE, DelayService.MAX_DELAY_MS);
    }
}
