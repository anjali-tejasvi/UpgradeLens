package dev.upgradelens.model;

/**
 * Describes how a dependency version was determined during POM parsing.
 */
public enum VersionSource {
    EXPLICIT,
    PROPERTY,
    DEPENDENCY_MANAGEMENT,
    BOM_MANAGED,
    UNRESOLVED
}
