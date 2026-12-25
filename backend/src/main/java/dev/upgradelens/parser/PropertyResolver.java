package dev.upgradelens.parser;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Resolves Maven {@code ${...}} property placeholders with cycle detection and max depth 5.
 * Supports {@code <properties>} entries, {@code ${project.version}}, and {@code ${project.parent.version}}.
 */
public final class PropertyResolver {

    public static final int MAX_DEPTH = 5;
    private static final Pattern PLACEHOLDER_PATTERN = Pattern.compile("\\$\\{([^}]+)}");

    private final Map<String, String> properties;
    private final String projectVersion;
    private final String projectParentVersion;

    public PropertyResolver(
            Map<String, String> properties,
            String projectVersion,
            String projectParentVersion) {
        this.properties = properties != null ? properties : Map.of();
        this.projectParentVersion = normalizeBlank(projectParentVersion);
        String explicitProjectVersion = normalizeBlank(projectVersion);
        this.projectVersion = explicitProjectVersion != null ? explicitProjectVersion : this.projectParentVersion;
    }

    public ResolutionResult resolve(String rawValue) {
        if (rawValue == null) {
            return new ResolutionResult(null, false, false, List.of());
        }
        String trimmed = rawValue.trim();
        if (trimmed.isEmpty()) {
            return new ResolutionResult("", false, false, List.of());
        }

        boolean usedProperty = trimmed.contains("${");
        List<String> warnings = new ArrayList<>();
        Set<String> visiting = new LinkedHashSet<>();

        String resolved = resolveInternal(trimmed, 0, visiting, warnings);
        boolean fullyResolved = warnings.isEmpty() && !containsPlaceholder(resolved);
        return new ResolutionResult(resolved, fullyResolved, usedProperty, List.copyOf(warnings));
    }

    public static boolean containsPlaceholder(String value) {
        return value != null && value.contains("${");
    }

    private String resolveInternal(
            String input,
            int depth,
            Set<String> visiting,
            List<String> warnings) {
        Matcher matcher = PLACEHOLDER_PATTERN.matcher(input);
        StringBuilder result = new StringBuilder();
        boolean matched = false;

        while (matcher.find()) {
            matched = true;
            String key = matcher.group(1).trim();
            String replacement = resolvePlaceholder(key, depth, visiting, warnings);
            matcher.appendReplacement(result, Matcher.quoteReplacement(replacement));
        }
        if (!matched) {
            return input;
        }
        matcher.appendTail(result);
        return result.toString();
    }

    private String resolvePlaceholder(
            String key,
            int depth,
            Set<String> visiting,
            List<String> warnings) {
        String literal = "${" + key + "}";

        if (key.isEmpty()) {
            warnings.add("Empty property placeholder '${}' cannot be resolved.");
            return literal;
        }
        if (visiting.contains(key)) {
            warnings.add("Circular property reference detected involving '" + literal + "'.");
            return literal;
        }
        if (depth >= MAX_DEPTH) {
            warnings.add("Property resolution exceeded maximum depth of " + MAX_DEPTH + " at '" + literal + "'.");
            return literal;
        }

        String candidate = lookup(key);
        if (candidate == null) {
            warnings.add("Unresolved property '" + literal + "'.");
            return literal;
        }

        visiting.add(key);
        try {
            return resolveInternal(candidate, depth + 1, visiting, warnings);
        } finally {
            visiting.remove(key);
        }
    }

    private String lookup(String key) {
        if ("project.parent.version".equals(key)) {
            return projectParentVersion;
        }
        if ("project.version".equals(key)) {
            return projectVersion;
        }
        String value = properties.get(key);
        return normalizeBlank(value);
    }

    private static String normalizeBlank(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    public record ResolutionResult(
            String value,
            boolean resolved,
            boolean usedProperty,
            List<String> warnings) {
    }
}
