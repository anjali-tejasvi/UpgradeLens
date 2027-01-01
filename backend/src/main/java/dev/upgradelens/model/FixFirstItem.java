package dev.upgradelens.model;

/**
 * Priority action item for the "What to fix first" section of an {@link AnalysisReport}.
 */
public record FixFirstItem(
        String dependency,
        String currentVersion,
        String latestStableVersion,
        RiskLevel risk,
        String reason) {
}
