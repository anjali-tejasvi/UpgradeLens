package dev.upgradelens.model;

import java.time.Instant;
import java.util.List;

/**
 * Top-level response payload for {@code POST /api/v1/analyze}.
 */
public record AnalysisReport(
        Instant analyzedAt,
        boolean partialData,
        List<String> warnings,
        RuntimeSection runtime,
        AnalysisSummary summary,
        List<DependencyFinding> dependencies,
        List<RoadmapStep> roadmap) {

    public AnalysisReport {
        warnings = warnings == null ? List.of() : List.copyOf(warnings);
        dependencies = dependencies == null ? List.of() : List.copyOf(dependencies);
        roadmap = roadmap == null ? List.of() : List.copyOf(roadmap);
    }
}
