package dev.upgradelens.model;

/**
 * Aggregate counts over {@code dependencies[]} only (excluding runtime components).
 */
public record AnalysisSummary(
        int totalDependencies,
        int red,
        int orange,
        int green,
        int unknown,
        int totalVulnerabilities) {
}
