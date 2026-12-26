package dev.upgradelens.model;

/**
 * Request payload for {@code POST /api/v1/analyze}.
 */
public record AnalyzeRequest(String pomXml) {
}
