package dev.upgradelens.parser;

import java.util.List;

/**
 * Structured output of parsing a Maven {@code pom.xml}.
 */
public record ParsedPom(
        String javaVersion,
        String springBootVersion,
        List<ParsedDependency> dependencies,
        List<String> warnings) {
}
