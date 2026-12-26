package dev.upgradelens.client;

import java.io.IOException;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Parses {@code endoflife.date} v1 product payloads ({@code {"result": {"releases": [...]}}})
 * while tolerating real-world schema traps: date-or-boolean lifecycle fields, string-or-number
 * cycle identifiers, and unknown extra JSON properties.
 */
final class EndOfLifeResponseParser {

    private final ObjectMapper objectMapper;

    EndOfLifeResponseParser(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper.copy()
                .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);
    }

    List<EolRelease> parseProductReleases(String rawJson) {
        if (rawJson == null || rawJson.isBlank()) {
            throw new IllegalArgumentException("Response body is empty.");
        }

        JsonNode root;
        try {
            root = objectMapper.readTree(rawJson);
        } catch (IOException e) {
            throw new IllegalArgumentException("Response body is not valid JSON.", e);
        }

        if (root == null || !root.isObject()) {
            throw new IllegalArgumentException("Expected a JSON object for endoflife.date v1 response.");
        }

        JsonNode result = root.get("result");
        if (result == null || !result.isObject()) {
            throw new IllegalArgumentException("Missing 'result' object in endoflife.date v1 response.");
        }

        JsonNode releasesNode = result.get("releases");
        if (releasesNode == null || !releasesNode.isArray()) {
            throw new IllegalArgumentException("Missing 'result.releases' array in endoflife.date v1 response.");
        }

        List<EolRelease> releases = new ArrayList<>();
        for (JsonNode item : releasesNode) {
            if (!item.isObject()) {
                continue;
            }
            EolRelease release = parseRelease(item);
            if (release != null) {
                releases.add(release);
            }
        }
        return List.copyOf(releases);
    }

    private EolRelease parseRelease(JsonNode item) {
        String cycle = normalizeCycle(firstNonNull(item, "name", "cycle"));
        if (cycle == null) {
            return null;
        }

        LocalDate releaseDate = parseIsoDate(item.get("releaseDate"));
        DateOrBoolean eol = parseDateOrBoolean(firstNonNull(item, "eol", "eolFrom"));
        DateOrBoolean support = parseDateOrBoolean(firstNonNull(item, "support", "eoasFrom"));
        DateOrBoolean lts = parseDateOrBoolean(firstNonNull(item, "lts", "ltsFrom"));

        Boolean isEolFlag = parseBoolean(item.get("isEol"));
        Boolean isLtsFlag = parseBoolean(item.get("isLts"));
        Boolean isMaintained = parseBoolean(item.get("isMaintained"));
        String latestVersion = parseLatestVersion(item.get("latest"));

        return new EolRelease(
                cycle,
                releaseDate,
                eol,
                support,
                lts,
                isEolFlag,
                isLtsFlag,
                isMaintained,
                latestVersion);
    }

    private static JsonNode firstNonNull(JsonNode node, String primary, String fallback) {
        JsonNode first = node.get(primary);
        if (first != null && !first.isNull()) {
            return first;
        }
        JsonNode second = node.get(fallback);
        return (second != null && !second.isNull()) ? second : null;
    }

    private static String normalizeCycle(JsonNode node) {
        if (node == null || node.isNull()) {
            return null;
        }
        if (node.isTextual() || node.isNumber()) {
            String value = node.asText().trim();
            return value.isEmpty() ? null : value;
        }
        return null;
    }

    private static DateOrBoolean parseDateOrBoolean(JsonNode node) {
        if (node == null || node.isNull()) {
            return DateOrBoolean.unknown();
        }
        if (node.isBoolean()) {
            return DateOrBoolean.ofBoolean(node.booleanValue());
        }
        if (node.isTextual()) {
            return DateOrBoolean.parse(node.asText());
        }
        return DateOrBoolean.unknown();
    }

    private static Boolean parseBoolean(JsonNode node) {
        if (node == null || node.isNull() || !node.isBoolean()) {
            return null;
        }
        return node.booleanValue();
    }

    private static LocalDate parseIsoDate(JsonNode node) {
        if (node == null || node.isNull() || !node.isTextual()) {
            return null;
        }
        String text = node.asText().trim();
        if (text.isEmpty()) {
            return null;
        }
        try {
            return LocalDate.parse(text);
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    private static String parseLatestVersion(JsonNode latestNode) {
        if (latestNode == null || latestNode.isNull()) {
            return null;
        }
        if (latestNode.isObject()) {
            return normalizeCycle(latestNode.get("name"));
        }
        return normalizeCycle(latestNode);
    }
}
