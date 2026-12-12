package com.devsecops.lab2;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class ReportServiceTest {

    private final ReportService service = new ReportService();

    @Test
    void parsesAndRendersReport() throws Exception {
        JsonNode report = service.parseReport("""
                {"owner":"ana","project":"payments","critical":1,"high":3}
                """);
        String summary = service.renderSummary(report);
        assertEquals("Proyecto payments de ana: critical=1, high=3", summary);
    }

    @Test
    void missingFieldsUseDefaults() throws Exception {
        JsonNode report = service.parseReport("{}");
        String summary = service.renderSummary(report);
        assertTrue(summary.contains("unknown"));
        assertTrue(summary.contains("critical=0"));
    }
}
