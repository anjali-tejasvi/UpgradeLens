package dev.upgradelens.parser;

/**
 * Thrown when XML is well-formed but does not have a Maven {@code <project>} root element.
 */
public class NotAPomException extends RuntimeException {

    public NotAPomException(String message) {
        super(message);
    }
}
