package dev.upgradelens.client;

import java.util.List;

/**
 * Affected package entry extracted from an OSV vulnerability advisory.
 */
public record OsvAffectedPackage(
        String ecosystem,
        String name,
        String purl,
        List<OsvAffectedRange> ranges,
        List<String> versions) {

    public OsvAffectedPackage {
        ranges = ranges == null ? List.of() : List.copyOf(ranges);
        versions = versions == null ? List.of() : List.copyOf(versions);
    }
}
