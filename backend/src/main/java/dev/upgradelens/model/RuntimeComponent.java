package dev.upgradelens.model;

import java.time.LocalDate;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * EOL and risk status for a detected runtime component (Java or Spring Boot).
 */
public record RuntimeComponent(
        String product,
        String currentVersion,
        String latestVersion,
        @JsonProperty("isEol") Boolean isEol,
        LocalDate eolDate,
        String source,
        RiskLevel risk,
        String notes) {
}
