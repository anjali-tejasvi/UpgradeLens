package dev.upgradelens.model;

/**
 * Runtime section of {@link AnalysisReport} containing Java and Spring Boot status.
 */
public record RuntimeSection(
        RuntimeComponent java,
        RuntimeComponent springBoot) {
}
