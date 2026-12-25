package dev.upgradelens.parser;

import dev.upgradelens.model.VersionSource;

/**
 * Dependency metadata extracted from a Maven {@code pom.xml}.
 * {@code versionResolved} is {@code true} only when both coordinates and version are valid
 * and safe for external lookup.
 */
public record ParsedDependency(
        String groupId,
        String artifactId,
        String version,
        boolean versionResolved,
        VersionSource versionSource,
        String scope,
        boolean optional) {
}
