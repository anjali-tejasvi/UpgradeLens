package dev.upgradelens.client;

import java.util.List;

/**
 * Aggregated result of querying a list of parsed dependencies against OSV.dev.
 */
public record OsvBatchResult(
        List<OsvDependencyResult> results,
        boolean partialData,
        List<String> warnings) {

    public OsvBatchResult {
        results = results == null ? List.of() : List.copyOf(results);
        warnings = warnings == null ? List.of() : List.copyOf(warnings);
    }
}
