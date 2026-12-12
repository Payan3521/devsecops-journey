package com.devsecops.lab4;

import com.devsecops.lab4.service.ExportService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * PoC seguro: 30 exportaciones dejan 30 FileInputStream abiertos. Se cierran
 * al final de la prueba para no afectar la maquina.
 */
class ResourceLeakPocTest {

    @AfterEach
    void cleanup() {
        ExportService.closeAllForTest();
    }

    @Test
    void everyExportLeavesAnOpenStream() throws Exception {
        ExportService service = new ExportService();
        try {
            for (int i = 0; i < 30; i++) {
                service.export("export-" + i);
            }

            assertEquals(30, ExportService.openStreams());
            assertEquals(Integer.MAX_VALUE, ExportService.maxOpenStreams());
            assertTrue(ExportService.openStreams() > 0);
        } finally {
            service.close();
        }
    }
}
