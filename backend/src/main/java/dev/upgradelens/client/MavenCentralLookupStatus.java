package dev.upgradelens.client;

/**
 * Outcome of a Maven Central {@code maven-metadata.xml} lookup.
 */
public enum MavenCentralLookupStatus {
    FOUND,
    SKIPPED,
    UNAVAILABLE
}
