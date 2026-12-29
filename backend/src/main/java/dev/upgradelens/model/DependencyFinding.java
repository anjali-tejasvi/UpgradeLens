package dev.upgradelens.model;

import java.util.List;

/**
 * Evaluated dependency finding with risk classification, reasons, and OSV vulnerabilities.
 */
public record DependencyFinding(
        String groupId,
        String artifactId,
        String version,
        boolean versionResolved,
        VersionSource versionSource,
        String scope,
        boolean optional,
        RiskLevel risk,
        List<String> reasons,
        String fixedVersion,
        String fixNote,
        List<Vulnerability> vulnerabilities,
        String latestStableVersion,
        boolean majorVersionBehind) {

    public DependencyFinding {
        reasons = reasons == null ? List.of() : List.copyOf(reasons);
        vulnerabilities = vulnerabilities == null ? List.of() : List.copyOf(vulnerabilities);
        risk = risk == null ? RiskLevel.UNKNOWN : risk;
    }
}
