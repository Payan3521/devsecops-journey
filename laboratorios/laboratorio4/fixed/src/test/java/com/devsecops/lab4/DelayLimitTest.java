package com.devsecops.lab4;

import com.devsecops.lab4.service.DelayService;
import com.devsecops.lab4.service.ValidationException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

class DelayLimitTest {

    @Test
    void delayIsCapped() {
        DelayService service = new DelayService();

        assertDoesNotThrow(() -> service.delay(DelayService.MAX_DELAY_MS));
        assertThrows(ValidationException.class,
                () -> service.delay(DelayService.MAX_DELAY_MS + 1));
        assertThrows(ValidationException.class, () -> service.delay(-1));
    }
}
