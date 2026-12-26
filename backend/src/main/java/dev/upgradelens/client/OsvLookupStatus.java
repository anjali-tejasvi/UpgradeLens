package dev.upgradelens.client;

/**
 * Outcome status for an individual dependency lookup against OSV.dev.
 * Keeps clean empty results ({@link #NO_VULNERABILITIES}) strictly distinct from
 * skipped, truncated, or failed lookups.
 */
public enum OsvLookupStatus {
    FOUND,
    NO_VULNERABILITIES,
    SKIPPED,
    TRUNCATED,
    UNAVAILABLE
}
