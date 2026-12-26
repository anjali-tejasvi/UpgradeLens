package dev.upgradelens.client;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.upgradelens.model.Severity;

/**
 * Parses OSV.dev {@code /v1/querybatch} and {@code /v1/vulns/{id}} JSON responses.
 */
final class OsvResponseParser {

    static final String OSV_VULN_URL_PREFIX = "https://osv.dev/vulnerability/";

    private final ObjectMapper objectMapper;

    OsvResponseParser(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper.copy()
                .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);
    }

    List<BatchEntry> parseQueryBatchResponse(String rawJson, int expectedCount) {
        JsonNode root = readObject(rawJson, "querybatch");
        JsonNode resultsNode = root.get("results");
        if (resultsNode == null || !resultsNode.isArray()) {
            throw new IllegalArgumentException("Missing 'results' array in OSV querybatch response.");
        }
        if (resultsNode.size() != expectedCount) {
            throw new IllegalArgumentException("OSV querybatch returned " + resultsNode.size()
                    + " results, expected " + expectedCount + ".");
        }

        List<BatchEntry> entries = new ArrayList<>(resultsNode.size());
        for (JsonNode resultNode : resultsNode) {
            if (!resultNode.isObject()) {
                entries.add(new BatchEntry(List.of(), null));
                continue;
            }
            Set<String> vulnIds = new LinkedHashSet<>();
            JsonNode vulnsNode = resultNode.get("vulns");
            if (vulnsNode != null && vulnsNode.isArray()) {
                for (JsonNode vulnNode : vulnsNode) {
                    if (vulnNode != null && vulnNode.isObject()) {
                        String id = textOrNull(vulnNode.get("id"));
                        if (id != null) {
                            vulnIds.add(id);
                        }
                    }
                }
            }
            String nextPageToken = textOrNull(resultNode.get("next_page_token"));
            entries.add(new BatchEntry(List.copyOf(vulnIds), nextPageToken));
        }
        return List.copyOf(entries);
    }

    OsvVulnerabilityDetail parseVulnerabilityDetail(String rawJson, String requestedId) {
        JsonNode root = readObject(rawJson, "vulns/" + requestedId);
        String id = textOrNull(root.get("id"));
        if (id == null) {
            throw new IllegalArgumentException("Missing 'id' in OSV vulnerability detail response.");
        }

        List<String> aliases = parseStringList(root.get("aliases"));
        String summary = textOrNull(root.get("summary"));
        if (summary == null) {
            summary = textOrNull(root.get("details"));
        }

        JsonNode databaseSpecific = root.get("database_specific");
        Severity severity = parseSeverity(databaseSpecific);
        Double cvssScore = extractNumericCvssScore(root, databaseSpecific);
        List<OsvAffectedPackage> affected = parseAffected(root.get("affected"));
        List<OsvReference> references = parseReferences(root.get("references"));

        return new OsvVulnerabilityDetail(
                id,
                aliases,
                summary,
                severity,
                cvssScore,
                affected,
                references,
                OSV_VULN_URL_PREFIX + id);
    }

    static Severity mapSeverity(String rawSeverity) {
        if (rawSeverity == null) {
            return Severity.UNKNOWN;
        }
        return switch (rawSeverity.trim().toUpperCase(Locale.ROOT)) {
            case "CRITICAL" -> Severity.CRITICAL;
            case "HIGH" -> Severity.HIGH;
            case "MODERATE", "MEDIUM" -> Severity.MEDIUM;
            case "LOW" -> Severity.LOW;
            default -> Severity.UNKNOWN;
        };
    }

    private Severity parseSeverity(JsonNode databaseSpecific) {
        if (databaseSpecific == null || !databaseSpecific.isObject()) {
            return Severity.UNKNOWN;
        }
        return mapSeverity(textOrNull(databaseSpecific.get("severity")));
    }

    /**
     * Retains a numeric CVSS score only when OSV supplies a plain numeric value directly.
     * CVSS vector strings (e.g. {@code CVSS:3.1/...}) are intentionally not parsed per SPEC.md.
     */
    private Double extractNumericCvssScore(JsonNode root, JsonNode databaseSpecific) {
        if (databaseSpecific != null && databaseSpecific.isObject()) {
            Double direct = numericOrNull(databaseSpecific.get("cvss_score"));
            if (direct != null) {
                return direct;
            }
            direct = numericOrNull(databaseSpecific.get("cvssScore"));
            if (direct != null) {
                return direct;
            }
        }
        JsonNode severityArray = root.get("severity");
        if (severityArray != null && severityArray.isArray()) {
            for (JsonNode entry : severityArray) {
                if (entry != null && entry.isObject()) {
                    Double score = numericOrNull(entry.get("score"));
                    if (score != null) {
                        return score;
                    }
                }
            }
        }
        return null;
    }

    private List<OsvAffectedPackage> parseAffected(JsonNode affectedNode) {
        if (affectedNode == null || !affectedNode.isArray()) {
            return List.of();
        }
        List<OsvAffectedPackage> packages = new ArrayList<>();
        for (JsonNode entry : affectedNode) {
            if (entry == null || !entry.isObject()) {
                continue;
            }
            JsonNode pkgNode = entry.get("package");
            String ecosystem = pkgNode != null && pkgNode.isObject() ? textOrNull(pkgNode.get("ecosystem")) : null;
            String name = pkgNode != null && pkgNode.isObject() ? textOrNull(pkgNode.get("name")) : null;
            String purl = pkgNode != null && pkgNode.isObject() ? textOrNull(pkgNode.get("purl")) : null;
            List<OsvAffectedRange> ranges = parseRanges(entry.get("ranges"));
            List<String> versions = parseStringList(entry.get("versions"));
            packages.add(new OsvAffectedPackage(ecosystem, name, purl, ranges, versions));
        }
        return List.copyOf(packages);
    }

    private List<OsvAffectedRange> parseRanges(JsonNode rangesNode) {
        if (rangesNode == null || !rangesNode.isArray()) {
            return List.of();
        }
        List<OsvAffectedRange> ranges = new ArrayList<>();
        for (JsonNode rangeNode : rangesNode) {
            if (rangeNode == null || !rangeNode.isObject()) {
                continue;
            }
            String type = textOrNull(rangeNode.get("type"));
            List<OsvAffectedRange.OsvRangeEvent> events = new ArrayList<>();
            JsonNode eventsNode = rangeNode.get("events");
            if (eventsNode != null && eventsNode.isArray()) {
                for (JsonNode eventNode : eventsNode) {
                    if (eventNode == null || !eventNode.isObject()) {
                        continue;
                    }
                    String introduced = textOrNull(eventNode.get("introduced"));
                    String fixed = textOrNull(eventNode.get("fixed"));
                    String lastAffected = textOrNull(eventNode.get("last_affected"));
                    if (introduced != null || fixed != null || lastAffected != null) {
                        events.add(new OsvAffectedRange.OsvRangeEvent(introduced, fixed, lastAffected));
                    }
                }
            }
            ranges.add(new OsvAffectedRange(type, events));
        }
        return List.copyOf(ranges);
    }

    private List<OsvReference> parseReferences(JsonNode refsNode) {
        if (refsNode == null || !refsNode.isArray()) {
            return List.of();
        }
        List<OsvReference> refs = new ArrayList<>();
        for (JsonNode refNode : refsNode) {
            if (refNode == null || !refNode.isObject()) {
                continue;
            }
            String url = textOrNull(refNode.get("url"));
            if (url != null) {
                refs.add(new OsvReference(textOrNull(refNode.get("type")), url));
            }
        }
        return List.copyOf(refs);
    }

    private JsonNode readObject(String rawJson, String context) {
        if (rawJson == null || rawJson.isBlank()) {
            throw new IllegalArgumentException("OSV " + context + " response body is empty.");
        }
        JsonNode root;
        try {
            root = objectMapper.readTree(rawJson);
        } catch (IOException e) {
            throw new IllegalArgumentException("OSV " + context + " response body is not valid JSON.", e);
        }
        if (root == null || !root.isObject()) {
            throw new IllegalArgumentException("Expected a JSON object for OSV " + context + " response.");
        }
        return root;
    }

    private static List<String> parseStringList(JsonNode node) {
        if (node == null || !node.isArray()) {
            return List.of();
        }
        List<String> values = new ArrayList<>();
        for (JsonNode item : node) {
            String text = textOrNull(item);
            if (text != null) {
                values.add(text);
            }
        }
        return List.copyOf(values);
    }

    private static String textOrNull(JsonNode node) {
        if (node == null || node.isNull() || !node.isTextual()) {
            return null;
        }
        String value = node.asText().trim();
        return value.isEmpty() ? null : value;
    }

    private static Double numericOrNull(JsonNode node) {
        if (node == null || node.isNull() || !node.isNumber()) {
            return null;
        }
        return node.doubleValue();
    }

    record BatchEntry(List<String> vulnIds, String nextPageToken) {
    }
}
