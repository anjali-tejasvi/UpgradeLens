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
        List<RoadmapStep> roadmap,
        List<FixFirstItem> fixFirst) {

    public AnalysisReport {
        warnings = warnings == null ? List.of() : List.copyOf(warnings);
        dependencies = dependencies == null ? List.of() : List.copyOf(dependencies);
        roadmap = roadmap == null ? List.of() : List.copyOf(roadmap);
        fixFirst = fixFirst == null ? List.of() : List.copyOf(fixFirst);
    }
}
