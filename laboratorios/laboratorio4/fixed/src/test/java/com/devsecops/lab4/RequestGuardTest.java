package com.devsecops.lab4;

import com.devsecops.lab4.service.ValidationException;
import com.devsecops.lab4.web.RequestGuard;
import com.devsecops.lab4.web.RequestTimeoutException;
import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class RequestGuardTest {

    @Test
    void fastTaskCompletes() throws Exception {
        try (RequestGuard guard = new RequestGuard(2)) {
            String result = guard.call(Duration.ofSeconds(1), () -> "ok");

            assertEquals("ok", result);
            assertEquals(2, guard.maxConcurrent());
        }
    }

    @Test
    void slowTaskIsInterruptedByTimeout() {
        try (RequestGuard guard = new RequestGuard(2)) {
            assertThrows(RequestTimeoutException.class, () -> guard.call(
                    Duration.ofMillis(100),
                    () -> {
                        Thread.sleep(2_000);
                        return "tarde";
                    }));
        }
    }

    @Test
    void taskExceptionsArePropagated() {
        try (RequestGuard guard = new RequestGuard(1)) {
            assertThrows(ValidationException.class, () -> guard.call(
                    Duration.ofSeconds(1),
                    () -> {
                        throw new ValidationException("entrada invalida");
                    }));
        }
    }
}
