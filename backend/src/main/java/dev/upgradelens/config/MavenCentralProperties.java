package dev.upgradelens.config;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Configuration properties for the Maven Central {@code maven-metadata.xml} client.
 */
@ConfigurationProperties(prefix = "upgradelens.maven-central")
public record MavenCentralProperties(
        String baseUrl,
        Duration cacheTtl,
        int maxCacheEntries,
        Duration connectTimeout,
        Duration readTimeout,
        int maxResponseBytes) {

    public static final String DEFAULT_BASE_URL = "https://repo1.maven.org/maven2";
    public static final Duration DEFAULT_CACHE_TTL = Duration.ofHours(6);
    public static final int DEFAULT_MAX_CACHE_ENTRIES = 500;
    public static final Duration DEFAULT_CONNECT_TIMEOUT = Duration.ofSeconds(3);
    public static final Duration DEFAULT_READ_TIMEOUT = Duration.ofSeconds(4);
    public static final int DEFAULT_MAX_RESPONSE_BYTES = 1_048_576;

    public MavenCentralProperties {
        baseUrl = (baseUrl == null || baseUrl.isBlank()) ? DEFAULT_BASE_URL : stripTrailingSlash(baseUrl.trim());
        cacheTtl = isPositive(cacheTtl) ? cacheTtl : DEFAULT_CACHE_TTL;
        maxCacheEntries = maxCacheEntries > 0 ? maxCacheEntries : DEFAULT_MAX_CACHE_ENTRIES;
        connectTimeout = isPositive(connectTimeout) ? connectTimeout : DEFAULT_CONNECT_TIMEOUT;
        readTimeout = isPositive(readTimeout) ? readTimeout : DEFAULT_READ_TIMEOUT;
        maxResponseBytes = maxResponseBytes > 0 ? maxResponseBytes : DEFAULT_MAX_RESPONSE_BYTES;
    }

    public static MavenCentralProperties defaults() {
        return new MavenCentralProperties(
                DEFAULT_BASE_URL,
                DEFAULT_CACHE_TTL,
                DEFAULT_MAX_CACHE_ENTRIES,
                DEFAULT_CONNECT_TIMEOUT,
                DEFAULT_READ_TIMEOUT,
                DEFAULT_MAX_RESPONSE_BYTES);
    }

    private static boolean isPositive(Duration duration) {
        return duration != null && !duration.isNegative() && !duration.isZero();
    }

    private static String stripTrailingSlash(String url) {
        return url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }
}
