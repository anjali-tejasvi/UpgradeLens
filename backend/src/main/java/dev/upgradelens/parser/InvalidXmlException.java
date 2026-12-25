package dev.upgradelens.parser;

/**
 * Thrown when input XML is malformed, blank, or rejected by security controls (e.g. DOCTYPE/XXE).
 */
public class InvalidXmlException extends RuntimeException {

    private final Integer line;
    private final Integer column;

    public InvalidXmlException(String message) {
        super(message);
        this.line = null;
        this.column = null;
    }

    public InvalidXmlException(String message, Throwable cause) {
        super(message, cause);
        this.line = null;
        this.column = null;
    }

    public InvalidXmlException(String message, int line, int column, Throwable cause) {
        super(message, cause);
        this.line = line > 0 ? line : null;
        this.column = column > 0 ? column : null;
    }

    public Integer getLine() {
        return line;
    }

    public Integer getColumn() {
        return column;
    }
}
