package com.devsecops.lab2;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.commons.text.StringSubstitutor;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;

/**
 * Servicio pequeño usado para practicar triage de dependencias.
 * Intencionalmente simple: el foco del lab es el grafo de dependencias, no la lógica de negocio.
 */
public class ReportService {
    private static final Logger log = LogManager.getLogger(ReportService.class);
    private final ObjectMapper mapper = new ObjectMapper();

    public JsonNode parseReport(String json) throws IOException {
        JsonNode node = mapper.readTree(json);
        log.info("Reporte parseado para owner={}", node.path("owner").asText("unknown"));
        return node;
    }

    public String renderSummary(JsonNode report) {
        Map<String, String> values = new HashMap<>();
        values.put("owner", report.path("owner").asText("unknown"));
        values.put("project", report.path("project").asText("unknown"));
        values.put("critical", report.path("critical").asText("0"));
        values.put("high", report.path("high").asText("0"));
        // StringSubstitutor reemplaza ${key} por valores del mapa.
        // Observación para el triage: ¿este uso expone la superficie vulnerable de la dependencia?
        StringSubstitutor substitutor = new StringSubstitutor(values);
        return substitutor.replace("Proyecto ${project} de ${owner}: critical=${critical}, high=${high}");
    }

    public String loadReport(Path path) throws IOException {
        // Lectura simple de archivo local para el ejercicio.
        return Files.readString(path);
    }
}
