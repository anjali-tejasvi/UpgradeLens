package dev.upgradelens.client;

/**
 * Outcome status of an {@link EndOfLifeClient} lookup.
 */
public enum EolLookupStatus {
    FOUND,
    UNKNOWN_CYCLE,
    UNAVAILABLE
}
