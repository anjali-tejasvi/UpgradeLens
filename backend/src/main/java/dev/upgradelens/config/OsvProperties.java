package dev.upgradelens.config;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Configuration properties for the OSV.dev API client.
 */
@ConfigurationProperties(prefix = "upgradelens.osv")
public record OsvProperties(
        String baseUrl,
        Duration cacheTtl,
        int maxCacheEntries,
        Duration connectTimeout,
        Duration queryBatchTimeout,
        Duration vulnDetailTimeout,
        Duration overallDeadline,
        int maxDependencies,
        int maxVulnDetails,
        int maxConcurrency) {

    public static final String DEFAULT_BASE_URL = "https://api.osv.dev/v1";
    public static final Duration DEFAULT_CACHE_TTL = Duration.ofHours(6);
    public static final int DEFAULT_MAX_CACHE_ENTRIES = 500;
    public static final Duration DEFAULT_CONNECT_TIMEOUT = Duration.ofSeconds(3);
    public static final Duration DEFAULT_QUERY_BATCH_TIMEOUT = Duration.ofSeconds(5);
    public static final Duration DEFAULT_VULN_DETAIL_TIMEOUT = Duration.ofSeconds(3);
    public static final Duration DEFAULT_OVERALL_DEADLINE = Duration.ofSeconds(12);
    public static final int DEFAULT_MAX_DEPENDENCIES = 100;
    public static final int DEFAULT_MAX_VULN_DETAILS = 50;
    public static final int DEFAULT_MAX_CONCURRENCY = 6;

    public OsvProperties {
        baseUrl = (baseUrl == null || baseUrl.isBlank()) ? DEFAULT_BASE_URL : stripTrailingSlash(baseUrl.trim());
        cacheTtl = isPositive(cacheTtl) ? cacheTtl : DEFAULT_CACHE_TTL;
        maxCacheEntries = maxCacheEntries > 0 ? maxCacheEntries : DEFAULT_MAX_CACHE_ENTRIES;
        connectTimeout = isPositive(connectTimeout) ? connectTimeout : DEFAULT_CONNECT_TIMEOUT;
        queryBatchTimeout = isPositive(queryBatchTimeout) ? queryBatchTimeout : DEFAULT_QUERY_BATCH_TIMEOUT;
        vulnDetailTimeout = isPositive(vulnDetailTimeout) ? vulnDetailTimeout : DEFAULT_VULN_DETAIL_TIMEOUT;
        overallDeadline = isPositive(overallDeadline) ? overallDeadline : DEFAULT_OVERALL_DEADLINE;
        maxDependencies = maxDependencies > 0 ? maxDependencies : DEFAULT_MAX_DEPENDENCIES;
        maxVulnDetails = maxVulnDetails > 0 ? maxVulnDetails : DEFAULT_MAX_VULN_DETAILS;
        maxConcurrency = maxConcurrency > 0 ? maxConcurrency : DEFAULT_MAX_CONCURRENCY;
    }

    public static OsvProperties defaults() {
        return new OsvProperties(
                DEFAULT_BASE_URL,
                DEFAULT_CACHE_TTL,
                DEFAULT_MAX_CACHE_ENTRIES,
                DEFAULT_CONNECT_TIMEOUT,
                DEFAULT_QUERY_BATCH_TIMEOUT,
                DEFAULT_VULN_DETAIL_TIMEOUT,
                DEFAULT_OVERALL_DEADLINE,
                DEFAULT_MAX_DEPENDENCIES,
                DEFAULT_MAX_VULN_DETAILS,
                DEFAULT_MAX_CONCURRENCY);
    }

    private static boolean isPositive(Duration duration) {
        return duration != null && !duration.isNegative() && !duration.isZero();
    }

    private static String stripTrailingSlash(String url) {
        return url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }
}
