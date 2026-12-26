package dev.upgradelens.client;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.regex.Pattern;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.upgradelens.config.OsvProperties;
import dev.upgradelens.parser.ParsedDependency;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClientResponseException;

/**
 * Bounded, cached client for OSV.dev ({@code POST /v1/querybatch} and {@code GET /v1/vulns/{id}}).
 * Never throws upstream HTTP, timeout, or parsing exceptions to callers; failures and skipped
 * dependencies are returned as typed non-clean results with warnings.
 */
@Component
public class OsvClient {

    private static final String ECOSYSTEM_MAVEN = "Maven";
    private static final Pattern SAFE_IDENTIFIER_PATTERN = Pattern.compile("^[A-Za-z0-9._-]+$");
    private static final Pattern WHITESPACE_PATTERN = Pattern.compile(".*\\s+.*");
    private static final int MAX_COORDINATE_LENGTH = 256;
    private static final int MAX_VULN_ID_LENGTH = 128;

    private final OsvProperties properties;
    private final RestClient queryBatchRestClient;
    private final RestClient vulnDetailRestClient;
    private final OsvResponseParser parser;
    private final Clock clock;
    private final ExecutorService executorService;
    private final BoundedTtlCache<String, OsvDependencyResult> dependencyCache;
    private final BoundedTtlCache<String, OsvVulnerabilityDetail> vulnDetailCache;

    public OsvClient(
            OsvProperties properties,
            @Qualifier("osvQueryBatchRestClient") RestClient queryBatchRestClient,
            @Qualifier("osvVulnDetailRestClient") RestClient vulnDetailRestClient,
            ObjectMapper objectMapper,
            Clock clock,
            @Qualifier("osvExecutorService") ExecutorService executorService) {
        this.properties = properties;
        this.queryBatchRestClient = queryBatchRestClient;
        this.vulnDetailRestClient = vulnDetailRestClient;
        this.parser = new OsvResponseParser(objectMapper);
        this.clock = clock;
        this.executorService = executorService;
        this.dependencyCache = new BoundedTtlCache<>(properties.maxCacheEntries(), properties.cacheTtl(), clock);
        this.vulnDetailCache = new BoundedTtlCache<>(properties.maxCacheEntries(), properties.cacheTtl(), clock);
    }

    public OsvBatchResult queryDependencies(List<ParsedDependency> dependencies) {
        return queryDependencies(dependencies, clock.instant().plus(properties.overallDeadline()));
    }

    public OsvBatchResult queryDependencies(List<ParsedDependency> dependencies, Instant deadline) {
        if (dependencies == null || dependencies.isEmpty()) {
            return new OsvBatchResult(List.of(), false, List.of());
        }

        Instant effectiveDeadline = deadline != null
                ? deadline
                : clock.instant().plus(properties.overallDeadline());
        List<OsvDependencyResult> output = new ArrayList<>(dependencies.size());
        for (int i = 0; i < dependencies.size(); i++) {
            output.add(null);
        }

        List<String> batchWarnings = new ArrayList<>();
        boolean partialData = false;
        List<PendingQuery> pending = new ArrayList<>();

        for (int i = 0; i < dependencies.size(); i++) {
            ParsedDependency dep = dependencies.get(i);
            String skipReason = validateForLookup(dep);
            if (skipReason != null) {
                output.set(i, OsvDependencyResult.skipped(dep.groupId(), dep.artifactId(), dep.version(), skipReason));
                batchWarnings.add(skipReason);
                partialData = true;
                continue;
            }

            String cacheKey = dependencyCacheKey(dep.groupId(), dep.artifactId(), dep.version());
            Optional<OsvDependencyResult> cached = dependencyCache.get(cacheKey);
            if (cached.isPresent()) {
                output.set(i, cached.get());
                continue;
            }

            if (pending.size() >= properties.maxDependencies()) {
                String warning = "OSV query cap (" + properties.maxDependencies()
                        + " dependencies) reached; skipped " + dep.groupId() + ":" + dep.artifactId()
                        + ":" + dep.version() + ".";
                output.set(i, OsvDependencyResult.truncated(
                        dep.groupId(), dep.artifactId(), dep.version(), List.of(), List.of(warning)));
                batchWarnings.add(warning);
                partialData = true;
                continue;
            }

            pending.add(new PendingQuery(i, dep, cacheKey));
        }

        if (!pending.isEmpty()) {
            BatchOutcome outcome = executePendingBatch(pending, output, effectiveDeadline);
            if (outcome.partialData()) {
                partialData = true;
            }
            batchWarnings.addAll(outcome.warnings());
        }

        return new OsvBatchResult(List.copyOf(output), partialData, List.copyOf(batchWarnings));
    }

    public void clearCaches() {
        dependencyCache.clear();
        vulnDetailCache.clear();
    }

    private BatchOutcome executePendingBatch(
            List<PendingQuery> pending,
            List<OsvDependencyResult> output,
            Instant deadline) {
        List<String> warnings = new ArrayList<>();
        if (!clock.instant().isBefore(deadline)) {
            String msg = "OSV lookup deadline exceeded before querybatch request.";
            for (PendingQuery item : pending) {
                output.set(item.index(), OsvDependencyResult.unavailable(
                        item.dep().groupId(), item.dep().artifactId(), item.dep().version(), msg));
            }
            warnings.add(msg);
            return new BatchOutcome(true, warnings);
        }

        BatchFetch fetch = callQueryBatch(pending);
        if (fetch.entries() == null) {
            for (PendingQuery item : pending) {
                output.set(item.index(), OsvDependencyResult.unavailable(
                        item.dep().groupId(), item.dep().artifactId(), item.dep().version(), fetch.error()));
            }
            warnings.add(fetch.error());
            return new BatchOutcome(true, warnings);
        }

        Set<String> uniqueValidIds = new LinkedHashSet<>();
        Map<String, String> invalidIdWarnings = new LinkedHashMap<>();
        for (OsvResponseParser.BatchEntry entry : fetch.entries()) {
            for (String rawId : entry.vulnIds()) {
                if (isValidVulnId(rawId)) {
                    uniqueValidIds.add(rawId);
                } else {
                    invalidIdWarnings.putIfAbsent(
                            rawId, "OSV returned invalid vulnerability ID '" + rawId + "'; detail lookup skipped.");
                }
            }
        }

        DetailFetchOutcome details = fetchVulnerabilityDetails(uniqueValidIds, deadline);
        boolean partialData = !invalidIdWarnings.isEmpty() || details.partialData();
        warnings.addAll(invalidIdWarnings.values());
        warnings.addAll(details.warnings());

        for (int i = 0; i < pending.size(); i++) {
            PendingQuery item = pending.get(i);
            ParsedDependency dep = item.dep();
            OsvResponseParser.BatchEntry entry = fetch.entries().get(i);

            List<OsvVulnerabilityDetail> resolvedVulns = new ArrayList<>();
            List<String> depWarnings = new ArrayList<>();
            boolean depPartial = false;

            if (entry.nextPageToken() != null) {
                String msg = "OSV results truncated for " + dep.groupId() + ":" + dep.artifactId()
                        + ":" + dep.version() + " (next_page_token present; pagination deferred).";
                depWarnings.add(msg);
                warnings.add(msg);
                depPartial = true;
                partialData = true;
            }

            for (String id : entry.vulnIds()) {
                String invalidWarning = invalidIdWarnings.get(id);
                if (invalidWarning != null) {
                    depWarnings.add(invalidWarning);
                    depPartial = true;
                    continue;
                }
                OsvVulnerabilityDetail detail = details.details().get(id);
                if (detail != null) {
                    resolvedVulns.add(detail);
                } else {
                    String reason = details.errors().getOrDefault(
                            id, "OSV vulnerability detail unavailable for '" + id + "'.");
                    depWarnings.add(reason);
                    depPartial = true;
                }
            }

            OsvDependencyResult result;
            if (entry.nextPageToken() != null) {
                result = OsvDependencyResult.truncated(
                        dep.groupId(), dep.artifactId(), dep.version(), resolvedVulns, depWarnings);
            } else if (entry.vulnIds().isEmpty()) {
                result = OsvDependencyResult.clean(dep.groupId(), dep.artifactId(), dep.version());
                dependencyCache.put(item.cacheKey(), result);
            } else if (resolvedVulns.isEmpty() && depPartial) {
                result = OsvDependencyResult.unavailable(
                        dep.groupId(), dep.artifactId(), dep.version(), String.join(" ", depWarnings));
            } else {
                result = OsvDependencyResult.found(
                        dep.groupId(), dep.artifactId(), dep.version(), resolvedVulns, depPartial, depWarnings);
                if (!depPartial) {
                    dependencyCache.put(item.cacheKey(), result);
                }
            }

            if (depPartial) {
                partialData = true;
            }
            output.set(item.index(), result);
        }

        return new BatchOutcome(partialData, warnings);
    }

    private BatchFetch callQueryBatch(List<PendingQuery> pending) {
        List<QueryBatchItem> queries = pending.stream()
                .map(p -> new QueryBatchItem(
                        new QueryPackage(p.dep().groupId() + ":" + p.dep().artifactId(), ECOSYSTEM_MAVEN),
                        p.dep().version()))
                .toList();
        QueryBatchRequest requestBody = new QueryBatchRequest(queries);

        try {
            ResponseEntity<String> response = queryBatchRestClient.post()
                    .uri("/querybatch")
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(requestBody)
                    .retrieve()
                    .toEntity(String.class);

            if (!response.getStatusCode().is2xxSuccessful()) {
                return BatchFetch.fail("OSV querybatch returned HTTP " + response.getStatusCode().value() + ".");
            }
            MediaType contentType = response.getHeaders().getContentType();
            if (contentType != null && !isJsonContentType(contentType)) {
                return BatchFetch.fail("OSV querybatch returned non-JSON content type '" + contentType + "'.");
            }
            List<OsvResponseParser.BatchEntry> entries =
                    parser.parseQueryBatchResponse(response.getBody(), pending.size());
            return BatchFetch.ok(entries);
        } catch (RestClientResponseException e) {
            return BatchFetch.fail("OSV querybatch returned HTTP " + e.getStatusCode().value() + ".");
        } catch (ResourceAccessException e) {
            return BatchFetch.fail("OSV querybatch is unreachable or timed out.");
        } catch (RestClientException e) {
            return BatchFetch.fail("OSV querybatch lookup failed.");
        } catch (IllegalArgumentException e) {
            return BatchFetch.fail("OSV querybatch returned invalid data: " + e.getMessage());
        }
    }

    private DetailFetchOutcome fetchVulnerabilityDetails(Set<String> uniqueValidIds, Instant deadline) {
        Map<String, OsvVulnerabilityDetail> resolved = new LinkedHashMap<>();
        Map<String, String> errors = new LinkedHashMap<>();
        List<String> warnings = new ArrayList<>();
        boolean partialData = false;

        List<String> toFetch = new ArrayList<>();
        for (String id : uniqueValidIds) {
            Optional<OsvVulnerabilityDetail> cached = vulnDetailCache.get(id);
            if (cached.isPresent()) {
                resolved.put(id, cached.get());
                continue;
            }
            if (toFetch.size() >= properties.maxVulnDetails()) {
                String msg = "OSV vulnerability detail cap (" + properties.maxVulnDetails()
                        + ") reached; skipped detail fetch for '" + id + "'.";
                errors.put(id, msg);
                warnings.add(msg);
                partialData = true;
                continue;
            }
            toFetch.add(id);
        }

        if (toFetch.isEmpty()) {
            return new DetailFetchOutcome(resolved, errors, partialData, warnings);
        }

        if (properties.maxConcurrency() <= 1 || toFetch.size() == 1) {
            for (String id : toFetch) {
                if (!clock.instant().isBefore(deadline)) {
                    String msg = "OSV lookup deadline exceeded before fetching vulnerability '" + id + "'.";
                    errors.put(id, msg);
                    warnings.add(msg);
                    partialData = true;
                    continue;
                }
                DetailFetch single = callVulnDetail(id);
                if (single.detail() != null) {
                    vulnDetailCache.put(id, single.detail());
                    resolved.put(id, single.detail());
                } else {
                    errors.put(id, single.error());
                    warnings.add(single.error());
                    partialData = true;
                }
            }
            return new DetailFetchOutcome(resolved, errors, partialData, warnings);
        }

        Semaphore semaphore = new Semaphore(properties.maxConcurrency());
        Map<String, CompletableFuture<DetailFetch>> futures = new LinkedHashMap<>();
        for (String id : toFetch) {
            CompletableFuture<DetailFetch> future = CompletableFuture.supplyAsync(() -> {
                if (!clock.instant().isBefore(deadline)) {
                    return DetailFetch.fail("OSV lookup deadline exceeded before fetching vulnerability '" + id + "'.");
                }
                boolean acquired = false;
                try {
                    long remainingMillis = Math.max(1L, Duration.between(clock.instant(), deadline).toMillis());
                    acquired = semaphore.tryAcquire(remainingMillis, TimeUnit.MILLISECONDS);
                    if (!acquired) {
                        return DetailFetch.fail(
                                "OSV lookup deadline exceeded while waiting to fetch vulnerability '" + id + "'.");
                    }
                    if (!clock.instant().isBefore(deadline)) {
                        return DetailFetch.fail(
                                "OSV lookup deadline exceeded before fetching vulnerability '" + id + "'.");
                    }
                    return callVulnDetail(id);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return DetailFetch.fail("OSV vulnerability detail fetch interrupted for '" + id + "'.");
                } finally {
                    if (acquired) {
                        semaphore.release();
                    }
                }
            }, executorService);
            futures.put(id, future);
        }

        for (Map.Entry<String, CompletableFuture<DetailFetch>> entry : futures.entrySet()) {
            String id = entry.getKey();
            long remainingMillis = Math.max(0L, Duration.between(clock.instant(), deadline).toMillis());
            try {
                DetailFetch result = entry.getValue().get(remainingMillis, TimeUnit.MILLISECONDS);
                if (result.detail() != null) {
                    vulnDetailCache.put(id, result.detail());
                    resolved.put(id, result.detail());
                } else {
                    errors.put(id, result.error());
                    warnings.add(result.error());
                    partialData = true;
                }
            } catch (TimeoutException e) {
                entry.getValue().cancel(true);
                String msg = "OSV lookup deadline exceeded while fetching vulnerability '" + id + "'.";
                errors.put(id, msg);
                warnings.add(msg);
                partialData = true;
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                String msg = "OSV vulnerability detail fetch interrupted for '" + id + "'.";
                errors.put(id, msg);
                warnings.add(msg);
                partialData = true;
            } catch (ExecutionException e) {
                String msg = "OSV vulnerability detail fetch failed for '" + id + "'.";
                errors.put(id, msg);
                warnings.add(msg);
                partialData = true;
            }
        }

        return new DetailFetchOutcome(resolved, errors, partialData, warnings);
    }

    private DetailFetch callVulnDetail(String vulnId) {
        try {
            ResponseEntity<String> response = vulnDetailRestClient.get()
                    .uri("/vulns/{id}", vulnId)
                    .retrieve()
                    .toEntity(String.class);

            if (!response.getStatusCode().is2xxSuccessful()) {
                return DetailFetch.fail("OSV vulns/" + vulnId + " returned HTTP "
                        + response.getStatusCode().value() + ".");
            }
            MediaType contentType = response.getHeaders().getContentType();
            if (contentType != null && !isJsonContentType(contentType)) {
                return DetailFetch.fail("OSV vulns/" + vulnId + " returned non-JSON content type '"
                        + contentType + "'.");
            }
            return DetailFetch.ok(parser.parseVulnerabilityDetail(response.getBody(), vulnId));
        } catch (RestClientResponseException e) {
            return DetailFetch.fail("OSV vulns/" + vulnId + " returned HTTP " + e.getStatusCode().value() + ".");
        } catch (ResourceAccessException e) {
            return DetailFetch.fail("OSV vulns/" + vulnId + " is unreachable or timed out.");
        } catch (RestClientException e) {
            return DetailFetch.fail("OSV vulns/" + vulnId + " lookup failed.");
        } catch (IllegalArgumentException e) {
            return DetailFetch.fail("OSV vulns/" + vulnId + " returned invalid data: " + e.getMessage());
        }
    }

    private static String validateForLookup(ParsedDependency dep) {
        if (dep == null) {
            return "Skipped null dependency entry.";
        }
        String label = safeLabel(dep.groupId()) + ":" + safeLabel(dep.artifactId());
        if (!isValidCoordinate(dep.groupId())) {
            return "Skipped OSV lookup for '" + label + "': invalid groupId.";
        }
        if (!isValidCoordinate(dep.artifactId())) {
            return "Skipped OSV lookup for '" + label + "': invalid artifactId.";
        }
        if (!dep.versionResolved()) {
            return "Skipped OSV lookup for '" + label + "': version is unresolved or invalid.";
        }
        if (!isConcreteVersion(dep.version())) {
            return "Skipped OSV lookup for '" + label + "': version '" + safeLabel(dep.version())
                    + "' is not concrete.";
        }
        return null;
    }

    static boolean isValidCoordinate(String value) {
        if (value == null || value.isEmpty() || value.length() > MAX_COORDINATE_LENGTH) {
            return false;
        }
        if (value.contains("..") || value.contains("/") || value.contains("\\")) {
            return false;
        }
        return SAFE_IDENTIFIER_PATTERN.matcher(value).matches();
    }

    static boolean isValidVulnId(String value) {
        if (value == null || value.isEmpty() || value.length() > MAX_VULN_ID_LENGTH) {
            return false;
        }
        if (value.contains("..") || value.contains("/") || value.contains("\\")) {
            return false;
        }
        return SAFE_IDENTIFIER_PATTERN.matcher(value).matches();
    }

    static boolean isConcreteVersion(String version) {
        if (version == null || version.isBlank()) {
            return false;
        }
        if (version.contains("${")
                || version.indexOf('[') >= 0
                || version.indexOf(']') >= 0
                || version.indexOf('(') >= 0
                || version.indexOf(')') >= 0
                || version.indexOf(',') >= 0) {
            return false;
        }
        if (version.contains("..") || version.contains("/") || version.contains("\\")) {
            return false;
        }
        return !WHITESPACE_PATTERN.matcher(version).matches();
    }

    private static String dependencyCacheKey(String groupId, String artifactId, String version) {
        return groupId + ":" + artifactId + ":" + version;
    }

    private static String safeLabel(String value) {
        return value == null ? "<missing>" : value;
    }

    private static boolean isJsonContentType(MediaType contentType) {
        if (MediaType.APPLICATION_JSON.isCompatibleWith(contentType)) {
            return true;
        }
        String subtype = contentType.getSubtype();
        return subtype != null && subtype.endsWith("+json");
    }

    private record PendingQuery(int index, ParsedDependency dep, String cacheKey) {
    }

    private record BatchFetch(List<OsvResponseParser.BatchEntry> entries, String error) {
        static BatchFetch ok(List<OsvResponseParser.BatchEntry> entries) {
            return new BatchFetch(entries, null);
        }

        static BatchFetch fail(String error) {
            return new BatchFetch(null, error);
        }
    }

    private record DetailFetch(OsvVulnerabilityDetail detail, String error) {
        static DetailFetch ok(OsvVulnerabilityDetail detail) {
            return new DetailFetch(detail, null);
        }

        static DetailFetch fail(String error) {
            return new DetailFetch(null, error);
        }
    }

    private record DetailFetchOutcome(
            Map<String, OsvVulnerabilityDetail> details,
            Map<String, String> errors,
            boolean partialData,
            List<String> warnings) {
    }

    private record BatchOutcome(boolean partialData, List<String> warnings) {
    }

    private record QueryBatchRequest(List<QueryBatchItem> queries) {
    }

    private record QueryBatchItem(QueryPackage packageInfo, String version) {
        // Explicit property name matching OSV API JSON field "package" (Java reserved keyword).
        @com.fasterxml.jackson.annotation.JsonProperty("package")
        @Override
        public QueryPackage packageInfo() {
            return packageInfo;
        }
    }

    private record QueryPackage(String name, String ecosystem) {
    }
}
