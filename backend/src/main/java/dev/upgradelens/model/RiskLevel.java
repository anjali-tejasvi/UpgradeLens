package dev.upgradelens.model;

/**
 * Risk classification levels per SPEC.md section 4 and 6.
 * Declaration order defines sort precedence: RED -> ORANGE -> GREEN -> UNKNOWN.
 */
public enum RiskLevel {
    RED,
    ORANGE,
    GREEN,
    UNKNOWN
}
