package com.devsecops.lab2;

import com.fasterxml.jackson.databind.JsonNode;

public class App {
    public static void main(String[] args) throws Exception {
        String json = args.length > 0 ? args[0]
                : "{\"owner\":\"ana\",\"project\":\"demo\",\"critical\":1,\"high\":2}";
        ReportService service = new ReportService();
        JsonNode report = service.parseReport(json);
        System.out.println(service.renderSummary(report));
    }
}
