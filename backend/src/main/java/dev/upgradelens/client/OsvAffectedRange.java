package dev.upgradelens.client;

import java.util.List;

/**
 * Affected version range extracted from an OSV vulnerability advisory.
 */
public record OsvAffectedRange(String type, List<OsvRangeEvent> events) {

    public OsvAffectedRange {
        events = events == null ? List.of() : List.copyOf(events);
    }

    public record OsvRangeEvent(String introduced, String fixed, String lastAffected) {
    }
}
