package com.devsecops.lab4;

import com.devsecops.lab4.service.ExportService;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class ResourceLifecycleTest {

    @Test
    void everyExportClosesItsStream() throws Exception {
        ExportService service = new ExportService();
        try {
            for (int i = 0; i < 50; i++) {
                service.export("export-" + i);
                assertEquals(0, service.openStreams(),
                        "no debe quedar ningun stream abierto tras cada exportacion");
            }

            assertEquals(0, service.openStreams());
            assertEquals(1, ExportService.MAX_OPEN_STREAMS);
        } finally {
            service.close();
        }
    }
}
