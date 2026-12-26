package dev.upgradelens.api;

import java.net.URI;

import dev.upgradelens.parser.InvalidXmlException;
import dev.upgradelens.parser.NotAPomException;
import dev.upgradelens.service.EmptyInputException;
import dev.upgradelens.service.PayloadTooLargeException;
import dev.upgradelens.service.UpstreamUnavailableException;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.context.request.ServletWebRequest;
import org.springframework.web.context.request.WebRequest;
import org.springframework.web.servlet.mvc.method.annotation.ResponseEntityExceptionHandler;

/**
 * Maps API exceptions to RFC 9457 {@link ProblemDetail} responses with {@code code} extension
 * per SPEC.md section 7.
 */
@RestControllerAdvice
public class GlobalExceptionHandler extends ResponseEntityExceptionHandler {

    @ExceptionHandler(EmptyInputException.class)
    public ProblemDetail handleEmptyInput(EmptyInputException ex, HttpServletRequest request) {
        return problem(HttpStatus.BAD_REQUEST, "Empty Input", ex.getMessage(), "EMPTY_INPUT", request);
    }

    @Override
    protected ResponseEntity<Object> handleHttpMessageNotReadable(
            HttpMessageNotReadableException ex,
            HttpHeaders headers,
            HttpStatusCode status,
            WebRequest request) {
        return badRequestEntity(request);
    }

    @Override
    protected ResponseEntity<Object> handleHttpMediaTypeNotSupported(
            HttpMediaTypeNotSupportedException ex,
            HttpHeaders headers,
            HttpStatusCode status,
            WebRequest request) {
        return badRequestEntity(request);
    }

    private ResponseEntity<Object> badRequestEntity(WebRequest request) {
        HttpServletRequest servletRequest = request instanceof ServletWebRequest swr ? swr.getRequest() : null;
        ProblemDetail pd = problem(
                HttpStatus.BAD_REQUEST,
                "Bad Request",
                "Request body must be valid JSON with a string 'pomXml' field.",
                "BAD_REQUEST",
                servletRequest);
        return ResponseEntity.badRequest().body(pd);
    }

    @ExceptionHandler(InvalidXmlException.class)
    public ProblemDetail handleInvalidXml(InvalidXmlException ex, HttpServletRequest request) {
        String detail = ex.getMessage();
        if (ex.getLine() != null && ex.getColumn() != null && (detail == null || !detail.contains("line "))) {
            detail = "Malformed XML at line " + ex.getLine() + ", column " + ex.getColumn() + ": " + detail;
        }
        return problem(HttpStatus.BAD_REQUEST, "Invalid XML", detail, "INVALID_XML", request);
    }

    @ExceptionHandler(NotAPomException.class)
    public ProblemDetail handleNotAPom(NotAPomException ex, HttpServletRequest request) {
        return problem(HttpStatus.BAD_REQUEST, "Not a Maven POM", ex.getMessage(), "NOT_A_POM", request);
    }

    @ExceptionHandler(PayloadTooLargeException.class)
    public ProblemDetail handlePayloadTooLarge(PayloadTooLargeException ex, HttpServletRequest request) {
        return problem(HttpStatus.PAYLOAD_TOO_LARGE, "Payload Too Large", ex.getMessage(), "PAYLOAD_TOO_LARGE", request);
    }

    @ExceptionHandler(UpstreamUnavailableException.class)
    public ProblemDetail handleUpstreamUnavailable(UpstreamUnavailableException ex, HttpServletRequest request) {
        return problem(HttpStatus.BAD_GATEWAY, "Upstream Unavailable", ex.getMessage(), "UPSTREAM_UNAVAILABLE", request);
    }

    @ExceptionHandler(Exception.class)
    public ProblemDetail handleUnexpected(Exception ex, HttpServletRequest request) {
        return problem(
                HttpStatus.INTERNAL_SERVER_ERROR,
                "Internal Server Error",
                "An unexpected internal error occurred.",
                "INTERNAL_ERROR",
                request);
    }

    private static ProblemDetail problem(
            HttpStatus status,
            String title,
            String detail,
            String code,
            HttpServletRequest request) {
        ProblemDetail pd = ProblemDetail.forStatusAndDetail(status, detail);
        pd.setType(URI.create("about:blank"));
        pd.setTitle(title);
        if (request != null && request.getRequestURI() != null) {
            pd.setInstance(URI.create(request.getRequestURI()));
        }
        pd.setProperty("code", code);
        return pd;
    }
}
