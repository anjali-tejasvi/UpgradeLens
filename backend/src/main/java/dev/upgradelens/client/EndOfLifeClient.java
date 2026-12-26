package dev.upgradelens.client;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.upgradelens.config.EndOfLifeProperties;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClientResponseException;

/**
 * Cached client for the {@code endoflife.date} v1 API supporting Java and Spring Boot only.
 * Upstream outages, timeouts, HTTP errors (including 404 HTML bodies), and malformed JSON
 * return an {@link EolLookupStatus#UNAVAILABLE} result without throwing or inventing dates.
 */
@Component
public class EndOfLifeClient {

    private static final Pattern LEGACY_JAVA_PATTERN = Pattern.compile("^1\\.(\\d+)(?:[._+-].*)?$");
    private static final Pattern MODERN_JAVA_PATTERN = Pattern.compile("^(\\d+)(?:[._+-].*)?$");

    private final EndOfLifeProperties properties;
    private final RestClient restClient;
    private final EndOfLifeResponseParser parser;
    private final Clock clock;
    private final ConcurrentMap<EolProduct, CacheEntry> cache = new ConcurrentHashMap<>();

    public EndOfLifeClient(
            EndOfLifeProperties properties,
            @Qualifier("endOfLifeRestClient") RestClient restClient,
            ObjectMapper objectMapper,
            Clock clock) {
        this.properties = properties;
        this.restClient = restClient;
        this.parser = new EndOfLifeResponseParser(objectMapper);
        this.clock = clock;
    }

    public EolLookupResult lookup(EolProduct product, String version) {
        if (product == null) {
            throw new IllegalArgumentException("product must not be null");
        }
        String normalizedVersion = version != null ? version.trim() : null;
        if (normalizedVersion == null || normalizedVersion.isEmpty()) {
            return EolLookupResult.unknownCycle(
                    product,
                    version,
                    null,
                    "No version detected for " + product.id() + ".");
        }

        FetchResult fetched = fetchReleases(product);
        if (fetched.releases() == null) {
            return EolLookupResult.unavailable(product, normalizedVersion, fetched.error());
        }

        LocalDate today = LocalDate.now(clock);
        boolean preferLts = product == EolProduct.JAVA;
        Optional<EolRelease> bestTarget = selectLongestRunwayTarget(fetched.releases(), today, preferLts);
        String targetVersion = bestTarget
                .map(r -> r.latestVersion() != null ? r.latestVersion() : r.cycle())
                .orElse(null);

        Optional<EolRelease> matched = matchCycle(product, normalizedVersion, fetched.releases());
        if (matched.isEmpty()) {
            return EolLookupResult.unknownCycle(
                    product,
                    normalizedVersion,
                    targetVersion,
                    "No matching endoflife.date cycle found for " + product.id() + " " + normalizedVersion + ".");
        }

        EolRelease release = matched.get();
        return new EolLookupResult(
                product,
                normalizedVersion,
                EolLookupStatus.FOUND,
                release.cycle(),
                release.latestVersion(),
                targetVersion,
                release.isEol(today),
                release.eolDate(),
                release.isLts(),
                null);
    }

    public Optional<EolRelease> findLongestRunwayTarget(EolProduct product, boolean ltsOnly) {
        FetchResult fetched = fetchReleases(product);
        if (fetched.releases() == null) {
            return Optional.empty();
        }
        return selectLongestRunwayTarget(fetched.releases(), LocalDate.now(clock), ltsOnly);
    }

    public void clearCache() {
        cache.clear();
    }

    private FetchResult fetchReleases(EolProduct product) {
        Instant now = clock.instant();
        CacheEntry cached = cache.get(product);
        if (cached != null && now.isBefore(cached.expiresAt())) {
            return FetchResult.ok(cached.releases());
        }

        String slug = resolveSlug(product);
        try {
            ResponseEntity<String> response = restClient.get()
                    .uri("/products/{product}", slug)
                    .retrieve()
                    .toEntity(String.class);

            if (!response.getStatusCode().is2xxSuccessful()) {
                return FetchResult.fail("endoflife.date returned HTTP " + response.getStatusCode().value()
                        + " for product '" + slug + "'.");
            }

            MediaType contentType = response.getHeaders().getContentType();
            if (contentType != null && !isJsonContentType(contentType)) {
                return FetchResult.fail("endoflife.date returned non-JSON content type '" + contentType
                        + "' for product '" + slug + "'.");
            }

            List<EolRelease> releases = parser.parseProductReleases(response.getBody());
            cache.put(product, new CacheEntry(releases, now.plus(properties.cacheTtl())));
            return FetchResult.ok(releases);
        } catch (RestClientResponseException e) {
            return FetchResult.fail("endoflife.date returned HTTP " + e.getStatusCode().value()
                    + " for product '" + slug + "'.");
        } catch (ResourceAccessException e) {
            return FetchResult.fail("endoflife.date is unreachable or timed out for product '" + slug + "'.");
        } catch (RestClientException e) {
            return FetchResult.fail("endoflife.date lookup failed for product '" + slug + "'.");
        } catch (IllegalArgumentException e) {
            return FetchResult.fail("endoflife.date returned invalid data for product '" + slug + "': "
                    + e.getMessage());
        }
    }

    private String resolveSlug(EolProduct product) {
        return switch (product) {
            case JAVA -> properties.javaProduct();
            case SPRING_BOOT -> properties.springBootProduct();
        };
    }

    private static boolean isJsonContentType(MediaType contentType) {
        if (MediaType.APPLICATION_JSON.isCompatibleWith(contentType)) {
            return true;
        }
        String subtype = contentType.getSubtype();
        return subtype != null && subtype.endsWith("+json");
    }

    static Optional<EolRelease> matchCycle(EolProduct product, String version, List<EolRelease> releases) {
        String lookupVersion = product == EolProduct.JAVA ? normalizeJavaMajor(version) : version;
        if (lookupVersion == null || lookupVersion.isEmpty()) {
            return Optional.empty();
        }

        EolRelease bestMatch = null;
        for (EolRelease release : releases) {
            String cycle = release.cycle();
            if (cycle == null || cycle.isEmpty()) {
                continue;
            }
            if (cycle.equals(lookupVersion)) {
                return Optional.of(release);
            }
            if (product != EolProduct.JAVA && isSegmentPrefix(lookupVersion, cycle)) {
                if (bestMatch == null || cycle.length() > bestMatch.cycle().length()) {
                    bestMatch = release;
                }
            }
        }
        return Optional.ofNullable(bestMatch);
    }

    private static boolean isSegmentPrefix(String version, String cycle) {
        if (!version.startsWith(cycle) || version.length() <= cycle.length()) {
            return false;
        }
        char boundary = version.charAt(cycle.length());
        return boundary == '.' || boundary == '-' || boundary == '+';
    }

    private static String normalizeJavaMajor(String raw) {
        Matcher legacy = LEGACY_JAVA_PATTERN.matcher(raw);
        if (legacy.matches()) {
            return legacy.group(1);
        }
        Matcher modern = MODERN_JAVA_PATTERN.matcher(raw);
        if (modern.matches()) {
            return modern.group(1);
        }
        return raw;
    }

    static Optional<EolRelease> selectLongestRunwayTarget(
            List<EolRelease> releases,
            LocalDate today,
            boolean ltsOnly) {
        List<EolRelease> supportedGa = releases.stream()
                .filter(r -> isSupportedGa(r, today))
                .toList();
        if (supportedGa.isEmpty()) {
            return Optional.empty();
        }

        List<EolRelease> candidates = supportedGa;
        if (ltsOnly) {
            List<EolRelease> ltsCandidates = supportedGa.stream()
                    .filter(r -> Boolean.TRUE.equals(r.isLts()))
                    .toList();
            if (!ltsCandidates.isEmpty()) {
                candidates = ltsCandidates;
            }
        }

        Comparator<EolRelease> comparator = Comparator
                .comparing((EolRelease r) -> hasFutureEolDate(r, today))
                .thenComparing(r -> r.eolDate() != null ? r.eolDate() : LocalDate.MIN)
                .thenComparing(r -> r.releaseDate() != null ? r.releaseDate() : LocalDate.MIN)
                .thenComparing((a, b) -> compareNumericVersions(a.cycle(), b.cycle()));

        return candidates.stream().max(comparator);
    }

    private static boolean isSupportedGa(EolRelease release, LocalDate today) {
        if (release.isPreRelease()) {
            return false;
        }
        if (release.releaseDate() != null && release.releaseDate().isAfter(today)) {
            return false;
        }
        Boolean eol = release.isEol(today);
        if (Boolean.TRUE.equals(eol)) {
            return false;
        }
        if (eol == null && !Boolean.TRUE.equals(release.isMaintained())) {
            return false;
        }
        return true;
    }

    private static boolean hasFutureEolDate(EolRelease release, LocalDate today) {
        return release.eolDate() != null && release.eolDate().isAfter(today);
    }

    private static int compareNumericVersions(String left, String right) {
        String[] a = left.split("[._+-]");
        String[] b = right.split("[._+-]");
        int max = Math.max(a.length, b.length);
        for (int i = 0; i < max; i++) {
            String partA = i < a.length ? a[i] : "0";
            String partB = i < b.length ? b[i] : "0";
            try {
                int cmp = Integer.compare(Integer.parseInt(partA), Integer.parseInt(partB));
                if (cmp != 0) {
                    return cmp;
                }
            } catch (NumberFormatException e) {
                int cmp = partA.compareTo(partB);
                if (cmp != 0) {
                    return cmp;
                }
            }
        }
        return 0;
    }

    private record CacheEntry(List<EolRelease> releases, Instant expiresAt) {
    }

    private record FetchResult(List<EolRelease> releases, String error) {
        static FetchResult ok(List<EolRelease> releases) {
            return new FetchResult(releases, null);
        }

        static FetchResult fail(String error) {
            return new FetchResult(null, error);
        }
    }
}
