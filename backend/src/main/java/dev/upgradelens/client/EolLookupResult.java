package dev.upgradelens.client;

import java.time.LocalDate;

/**
 * Result of looking up a runtime version against {@code endoflife.date}.
 * Unknown or unavailable lookups never invent an EOL date or status.
 */
public record EolLookupResult(
        EolProduct product,
        String requestedVersion,
        EolLookupStatus status,
        String matchedCycle,
        String latestVersion,
        String latestSupportedTarget,
        Boolean isEol,
        LocalDate eolDate,
        Boolean isLts,
        String warning) {

    public static EolLookupResult unknownCycle(
            EolProduct product,
            String requestedVersion,
            String latestSupportedTarget,
            String warning) {
        return new EolLookupResult(
                product,
                requestedVersion,
                EolLookupStatus.UNKNOWN_CYCLE,
                null,
                null,
                latestSupportedTarget,
                null,
                null,
                null,
                warning);
    }

    public static EolLookupResult unavailable(
            EolProduct product,
            String requestedVersion,
            String warning) {
        return new EolLookupResult(
                product,
                requestedVersion,
                EolLookupStatus.UNAVAILABLE,
                null,
                null,
                null,
                null,
                null,
                null,
                warning);
    }
}
