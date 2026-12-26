package dev.upgradelens.service;

/**
 * Thrown when {@code pomXml} is missing, null, or blank.
 */
public class EmptyInputException extends RuntimeException {

    public EmptyInputException(String message) {
        super(message);
    }
}
