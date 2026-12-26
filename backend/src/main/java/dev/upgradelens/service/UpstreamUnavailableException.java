package dev.upgradelens.service;

/**
 * Thrown when every attempted upstream lookup failed with no usable cache.
 */
public class UpstreamUnavailableException extends RuntimeException {

    public UpstreamUnavailableException(String message) {
        super(message);
    }
}
