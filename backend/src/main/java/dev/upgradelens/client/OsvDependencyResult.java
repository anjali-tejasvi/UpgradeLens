package dev.upgradelens.client;

import java.util.List;

/**
 * Typed OSV lookup result for a single dependency.
 */
public record OsvDependencyResult(
        String groupId,
        String artifactId,
        String version,
        OsvLookupStatus status,
        List<OsvVulnerabilityDetail> vulnerabilities,
        boolean partialData,
        List<String> warnings) {

    public OsvDependencyResult {
        vulnerabilities = vulnerabilities == null ? List.of() : List.copyOf(vulnerabilities);
        warnings = warnings == null ? List.of() : List.copyOf(warnings);
    }

    public static OsvDependencyResult clean(String groupId, String artifactId, String version) {
        return new OsvDependencyResult(
                groupId, artifactId, version, OsvLookupStatus.NO_VULNERABILITIES, List.of(), false, List.of());
    }

    public static OsvDependencyResult found(
            String groupId,
            String artifactId,
            String version,
            List<OsvVulnerabilityDetail> vulnerabilities,
            boolean partialData,
            List<String> warnings) {
        return new OsvDependencyResult(
                groupId, artifactId, version, OsvLookupStatus.FOUND, vulnerabilities, partialData, warnings);
    }

    public static OsvDependencyResult skipped(
            String groupId,
            String artifactId,
            String version,
            String warning) {
        return new OsvDependencyResult(
                groupId, artifactId, version, OsvLookupStatus.SKIPPED, List.of(), true, List.of(warning));
    }

    public static OsvDependencyResult truncated(
            String groupId,
            String artifactId,
            String version,
            List<OsvVulnerabilityDetail> vulnerabilities,
            List<String> warnings) {
        return new OsvDependencyResult(
                groupId, artifactId, version, OsvLookupStatus.TRUNCATED, vulnerabilities, true, warnings);
    }

    public static OsvDependencyResult unavailable(
            String groupId,
            String artifactId,
            String version,
            String warning) {
        return new OsvDependencyResult(
                groupId, artifactId, version, OsvLookupStatus.UNAVAILABLE, List.of(), true, List.of(warning));
    }
}
