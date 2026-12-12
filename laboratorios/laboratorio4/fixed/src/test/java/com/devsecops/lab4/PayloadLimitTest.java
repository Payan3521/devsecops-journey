package com.devsecops.lab4;

import com.devsecops.lab4.service.PayloadService;
import com.devsecops.lab4.service.PayloadTooLargeException;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class PayloadLimitTest {

    @Test
    void acceptsBodyUpToTheLimit() {
        byte[] body = new byte[PayloadService.MAX_BYTES];

        int bytes = assertDoesNotThrow(
                () -> new PayloadService().read(new ByteArrayInputStream(body), -1));

        assertEquals(PayloadService.MAX_BYTES, bytes);
    }

    @Test
    void rejectsChunkedBodyAboveTheLimit() {
        byte[] body = new byte[PayloadService.MAX_BYTES + 1];

        assertThrows(PayloadTooLargeException.class,
                () -> new PayloadService().read(new ByteArrayInputStream(body), -1));
    }

    @Test
    void rejectsDeclaredLengthAboveTheLimitBeforeReading() {
        byte[] body = new byte[10];

        assertThrows(PayloadTooLargeException.class,
                () -> new PayloadService().read(new ByteArrayInputStream(body),
                        PayloadService.MAX_BYTES + 1));
    }

    @Test
    void rejectsLyingContentLength() {
        byte[] body = new byte[PayloadService.MAX_BYTES * 2];

        assertThrows(PayloadTooLargeException.class,
                () -> new PayloadService().read(new ByteArrayInputStream(body), 1024));
    }
}
