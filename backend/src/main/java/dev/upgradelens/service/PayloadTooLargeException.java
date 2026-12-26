package dev.upgradelens.service;

/**
 * Thrown when {@code pomXml} exceeds the 512 KB UTF-8 byte-length limit.
 */
public class PayloadTooLargeException extends RuntimeException {

    public PayloadTooLargeException(String message) {
        super(message);
    }
}
