package dev.upgradelens.config;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Configuration properties for the {@code endoflife.date} v1 client.
 */
@ConfigurationProperties(prefix = "upgradelens.endoflife")
public record EndOfLifeProperties(
        String baseUrl,
        Duration cacheTtl,
        Duration connectTimeout,
        Duration readTimeout,
        String javaProduct,
        String springBootProduct) {

    public static final String DEFAULT_BASE_URL = "https://endoflife.date/api/v1";
    public static final Duration DEFAULT_CACHE_TTL = Duration.ofHours(6);
    public static final Duration DEFAULT_CONNECT_TIMEOUT = Duration.ofSeconds(4);
    public static final Duration DEFAULT_READ_TIMEOUT = Duration.ofSeconds(4);
    public static final String DEFAULT_JAVA_PRODUCT = "eclipse-temurin";
    public static final String DEFAULT_SPRING_BOOT_PRODUCT = "spring-boot";

    public EndOfLifeProperties {
        baseUrl = (baseUrl == null || baseUrl.isBlank()) ? DEFAULT_BASE_URL : stripTrailingSlash(baseUrl.trim());
        cacheTtl = (cacheTtl == null || cacheTtl.isNegative() || cacheTtl.isZero()) ? DEFAULT_CACHE_TTL : cacheTtl;
        connectTimeout = (connectTimeout == null || connectTimeout.isNegative() || connectTimeout.isZero())
                ? DEFAULT_CONNECT_TIMEOUT
                : connectTimeout;
        readTimeout = (readTimeout == null || readTimeout.isNegative() || readTimeout.isZero())
                ? DEFAULT_READ_TIMEOUT
                : readTimeout;
        javaProduct = (javaProduct == null || javaProduct.isBlank()) ? DEFAULT_JAVA_PRODUCT : javaProduct.trim();
        springBootProduct = (springBootProduct == null || springBootProduct.isBlank())
                ? DEFAULT_SPRING_BOOT_PRODUCT
                : springBootProduct.trim();
    }

    public static EndOfLifeProperties defaults() {
        return new EndOfLifeProperties(
                DEFAULT_BASE_URL,
                DEFAULT_CACHE_TTL,
                DEFAULT_CONNECT_TIMEOUT,
                DEFAULT_READ_TIMEOUT,
                DEFAULT_JAVA_PRODUCT,
                DEFAULT_SPRING_BOOT_PRODUCT);
    }

    private static String stripTrailingSlash(String url) {
        return url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }
}
