package dev.upgradelens.config;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.URI;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.Set;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Rejects HTTP requests whose body exceeds the configured byte limit (600 KB by default)
 * before JSON deserialization, returning an RFC 9457 {@link ProblemDetail} response.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class RequestBodySizeLimitFilter extends OncePerRequestFilter {

    public static final int DEFAULT_MAX_BODY_BYTES = 600 * 1024;
    private static final String ERROR_CODE = "PAYLOAD_TOO_LARGE";
    private static final int READ_BUFFER_SIZE = 8192;
    private static final Set<String> BODYLESS_METHODS = Set.of("GET", "HEAD", "OPTIONS", "TRACE");

    private final int maxBodyBytes;
    private final ObjectMapper objectMapper;

    public RequestBodySizeLimitFilter(
            @Value("${upgradelens.max-request-body-bytes:" + DEFAULT_MAX_BODY_BYTES + "}") int maxBodyBytes,
            ObjectMapper objectMapper) {
        if (maxBodyBytes <= 0) {
            throw new IllegalArgumentException("maxBodyBytes must be positive");
        }
        this.maxBodyBytes = maxBodyBytes;
        this.objectMapper = objectMapper;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {

        long contentLength = request.getContentLengthLong();
        if (contentLength > maxBodyBytes) {
            writePayloadTooLarge(request, response);
            return;
        }

        if (shouldInspectBody(request, contentLength)) {
            byte[] body = readUpToLimit(request.getInputStream());
            if (body == null) {
                writePayloadTooLarge(request, response);
                return;
            }
            filterChain.doFilter(new CachedBodyHttpServletRequest(request, body), response);
            return;
        }

        filterChain.doFilter(request, response);
    }

    private boolean shouldInspectBody(HttpServletRequest request, long contentLength) {
        if (contentLength == 0) {
            return false;
        }
        if (contentLength > 0) {
            return true;
        }
        // Unknown length (e.g. chunked transfer encoding): inspect methods that may carry a body.
        String method = request.getMethod();
        return method != null && !BODYLESS_METHODS.contains(method.toUpperCase());
    }

    /**
     * Reads at most {@code maxBodyBytes + 1} bytes from the input stream.
     * Returns {@code null} if the body exceeds {@code maxBodyBytes}.
     */
    private byte[] readUpToLimit(InputStream inputStream) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] chunk = new byte[READ_BUFFER_SIZE];
        int totalRead = 0;

        while (true) {
            int remainingAllowed = (maxBodyBytes - totalRead) + 1;
            int toRead = Math.min(chunk.length, remainingAllowed);
            int read = inputStream.read(chunk, 0, toRead);
            if (read == -1) {
                break;
            }
            totalRead += read;
            if (totalRead > maxBodyBytes) {
                return null;
            }
            buffer.write(chunk, 0, read);
        }

        return buffer.toByteArray();
    }

    private void writePayloadTooLarge(HttpServletRequest request, HttpServletResponse response) throws IOException {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(
                HttpStatus.PAYLOAD_TOO_LARGE,
                "Request body exceeds the maximum allowed size of " + maxBodyBytes + " bytes.");
        problem.setType(URI.create("about:blank"));
        problem.setTitle("Payload Too Large");
        String requestUri = request.getRequestURI();
        if (requestUri != null && !requestUri.isBlank()) {
            try {
                problem.setInstance(URI.create(requestUri));
            } catch (IllegalArgumentException ignored) {
                // Leave instance unset if the raw request URI is not a valid RFC 2396/3986 URI.
            }
        }
        problem.setProperty("code", ERROR_CODE);

        response.resetBuffer();
        response.setStatus(HttpStatus.PAYLOAD_TOO_LARGE.value());
        response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        objectMapper.writeValue(response.getOutputStream(), problem);
    }

    private static final class CachedBodyHttpServletRequest extends HttpServletRequestWrapper {

        private final byte[] body;

        private CachedBodyHttpServletRequest(HttpServletRequest request, byte[] body) {
            super(request);
            this.body = body;
        }

        @Override
        public ServletInputStream getInputStream() {
            return new CachedBodyServletInputStream(body);
        }

        @Override
        public BufferedReader getReader() {
            String encoding = getCharacterEncoding();
            Charset charset = encoding != null ? Charset.forName(encoding) : StandardCharsets.UTF_8;
            return new BufferedReader(new InputStreamReader(getInputStream(), charset));
        }

        @Override
        public int getContentLength() {
            return body.length;
        }

        @Override
        public long getContentLengthLong() {
            return body.length;
        }
    }

    private static final class CachedBodyServletInputStream extends ServletInputStream {

        private final ByteArrayInputStream delegate;

        private CachedBodyServletInputStream(byte[] body) {
            this.delegate = new ByteArrayInputStream(body);
        }

        @Override
        public int read() {
            return delegate.read();
        }

        @Override
        public int read(byte[] b, int off, int len) {
            return delegate.read(b, off, len);
        }

        @Override
        public boolean isFinished() {
            return delegate.available() == 0;
        }

        @Override
        public boolean isReady() {
            return true;
        }

        @Override
        public void setReadListener(ReadListener readListener) {
            throw new UnsupportedOperationException("Async reading is not supported");
        }
    }
}
