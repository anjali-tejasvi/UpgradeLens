package dev.upgradelens.model;

import java.util.List;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Single ordered step in the upgrade roadmap (maximum 3 steps in v1).
 */
public record RoadmapStep(
        int order,
        RoadmapPhase phase,
        String title,
        String fromVersion,
        String toVersion,
        RoadmapPriority priority,
        @JsonProperty("isIntermediateStep") boolean isIntermediateStep,
        List<String> warnings) {

    public RoadmapStep {
        warnings = warnings == null ? List.of() : List.copyOf(warnings);
    }
}
