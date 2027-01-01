package dev.upgradelens.service;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import dev.upgradelens.client.EndOfLifeClient;
import dev.upgradelens.client.EolLookupResult;
import dev.upgradelens.client.EolLookupStatus;
import dev.upgradelens.client.EolProduct;
import dev.upgradelens.client.MavenCentralClient;
import dev.upgradelens.client.MavenCentralLookupStatus;
import dev.upgradelens.client.MavenCentralMetadataResult;
import dev.upgradelens.client.OsvBatchResult;
import dev.upgradelens.client.OsvClient;
import dev.upgradelens.client.OsvDependencyResult;
import dev.upgradelens.client.OsvLookupStatus;
import dev.upgradelens.config.OsvProperties;
import dev.upgradelens.model.AnalysisReport;
import dev.upgradelens.model.AnalysisSummary;
import dev.upgradelens.model.DependencyFinding;
import dev.upgradelens.model.FixFirstItem;
import dev.upgradelens.model.RoadmapStep;
import dev.upgradelens.model.RuntimeComponent;
import dev.upgradelens.model.RuntimeSection;
import dev.upgradelens.parser.ParsedDependency;
import dev.upgradelens.parser.ParsedPom;
import dev.upgradelens.parser.PomExtractor;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Service;

/**
 * Orchestrates POM parsing, EOL, OSV &amp; Maven Central lookups within the overall 12-second
 * deadline, risk evaluation, dependency sorting, summary counting, and roadmap generation.
 */
@Service
public class AnalysisService {

    public static final int MAX_POM_XML_BYTES = 512 * 1024;

    private final PomExtractor pomExtractor;
    private final EndOfLifeClient endOfLifeClient;
    private final OsvClient osvClient;
    private final MavenCentralClient mavenCentralClient;
    private final RiskEvaluator riskEvaluator;
    private final RoadmapBuilder roadmapBuilder;
    private final OsvProperties osvProperties;
    private final Clock clock;
    private final ExecutorService executorService;

    public AnalysisService(
            PomExtractor pomExtractor,
            EndOfLifeClient endOfLifeClient,
            OsvClient osvClient,
            MavenCentralClient mavenCentralClient,
            RiskEvaluator riskEvaluator,
            RoadmapBuilder roadmapBuilder,
            OsvProperties osvProperties,
            Clock clock,
            @Qualifier("osvExecutorService") ExecutorService executorService) {
        this.pomExtractor = pomExtractor;
        this.endOfLifeClient = endOfLifeClient;
        this.osvClient = osvClient;
        this.mavenCentralClient = mavenCentralClient;
        this.riskEvaluator = riskEvaluator;
        this.roadmapBuilder = roadmapBuilder;
        this.osvProperties = osvProperties;
        this.clock = clock;
        this.executorService = executorService;
    }

    public AnalysisReport analyze(String pomXml) {
        if (pomXml == null || pomXml.isBlank()) {
            throw new EmptyInputException("pomXml must not be empty.");
        }
        if (pomXml.getBytes(StandardCharsets.UTF_8).length > MAX_POM_XML_BYTES) {
            throw new PayloadTooLargeException("pomXml exceeds the maximum allowed size of 512 KB.");
        }

        ParsedPom pom = pomExtractor.extract(pomXml);
        Instant deadline = clock.instant().plus(osvProperties.overallDeadline());
        LocalDate today = LocalDate.now(clock);

        Set<String> warnings = new LinkedHashSet<>(pom.warnings());
        boolean partialData = !pom.warnings().isEmpty();

        int attemptedUpstreams = 0;
        int failedUpstreams = 0;

        EolLookupResult javaEol = null;
        if (hasText(pom.javaVersion())) {
            attemptedUpstreams++;
            javaEol = lookupEolWithinDeadline(EolProduct.JAVA, pom.javaVersion(), deadline);
            if (javaEol.status() == EolLookupStatus.UNAVAILABLE) {
                failedUpstreams++;
            }
            if (hasText(javaEol.warning())) {
                warnings.add(javaEol.warning());
                partialData = true;
            }
        }

        EolLookupResult bootEol = null;
        if (hasText(pom.springBootVersion())) {
            attemptedUpstreams++;
            bootEol = lookupEolWithinDeadline(EolProduct.SPRING_BOOT, pom.springBootVersion(), deadline);
            if (bootEol.status() == EolLookupStatus.UNAVAILABLE) {
                failedUpstreams++;
            }
            if (hasText(bootEol.warning())) {
                warnings.add(bootEol.warning());
                partialData = true;
            }
        }

        OsvBatchResult osvBatch = queryOsvWithinDeadline(pom.dependencies(), deadline);
        if (osvBatch.partialData()) {
            partialData = true;
        }
        warnings.addAll(osvBatch.warnings());

        boolean osvAttempted = osvBatch.results().stream()
                .anyMatch(r -> r.status() != OsvLookupStatus.SKIPPED);
        if (osvAttempted) {
            attemptedUpstreams++;
            boolean anyUsableOsv = osvBatch.results().stream()
                    .anyMatch(r -> r.status() == OsvLookupStatus.FOUND
                            || r.status() == OsvLookupStatus.NO_VULNERABILITIES
                            || r.status() == OsvLookupStatus.TRUNCATED);
            if (!anyUsableOsv) {
                failedUpstreams++;
            }
        }

        if (attemptedUpstreams > 0 && failedUpstreams == attemptedUpstreams) {
            throw new UpstreamUnavailableException(
                    "All attempted upstream lookups (endoflife.date / OSV.dev) failed with no usable cache. Please retry.");
        }

        MavenCentralOutcome mavenCentralOutcome = lookupMavenCentralWithinDeadline(pom.dependencies(), deadline);
        if (mavenCentralOutcome.partialData()) {
            partialData = true;
        }
        warnings.addAll(mavenCentralOutcome.warnings());

        RuntimeComponent javaComponent = riskEvaluator.evaluateRuntime(
                EolProduct.JAVA, pom.javaVersion(), javaEol, today);
        RuntimeComponent bootComponent = riskEvaluator.evaluateRuntime(
                EolProduct.SPRING_BOOT, pom.springBootVersion(), bootEol, today);

        List<ParsedDependency> parsedDeps = pom.dependencies();
        List<OsvDependencyResult> osvResults = osvBatch.results();
        List<DependencyFinding> rawFindings = new ArrayList<>(parsedDeps.size());
        for (int i = 0; i < parsedDeps.size(); i++) {
            ParsedDependency dep = parsedDeps.get(i);
            if (!dep.versionResolved()) {
                partialData = true;
            }
            OsvDependencyResult osvResult = i < osvResults.size() ? osvResults.get(i) : null;
            String latestStable = mavenCentralOutcome.latestVersions().get(coordinateKey(dep));
            rawFindings.add(riskEvaluator.evaluateDependency(dep, osvResult, latestStable));
        }

        List<DependencyFinding> sortedFindings = riskEvaluator.sortDependencies(rawFindings);
        AnalysisSummary summary = riskEvaluator.summarize(sortedFindings);
        List<RoadmapStep> roadmap = roadmapBuilder.build(javaComponent, bootComponent, sortedFindings);
        List<FixFirstItem> fixFirst = riskEvaluator.selectFixFirst(sortedFindings);

        return new AnalysisReport(
                clock.instant(),
                partialData,
                List.copyOf(warnings),
                new RuntimeSection(javaComponent, bootComponent),
                summary,
                sortedFindings,
                roadmap,
                fixFirst);
    }

    private EolLookupResult lookupEolWithinDeadline(EolProduct product, String version, Instant deadline) {
        if (!clock.instant().isBefore(deadline)) {
            return EolLookupResult.unavailable(
                    product,
                    version,
                    "Overall 12s analysis deadline exceeded before endoflife.date lookup for " + product.id() + ".");
        }
        return endOfLifeClient.lookup(product, version);
    }

    private OsvBatchResult queryOsvWithinDeadline(List<ParsedDependency> dependencies, Instant deadline) {
        if (dependencies == null || dependencies.isEmpty()) {
            return new OsvBatchResult(List.of(), false, List.of());
        }
        if (!clock.instant().isBefore(deadline)) {
            String msg = "Overall 12s analysis deadline exceeded before OSV.dev lookup.";
            List<OsvDependencyResult> results = dependencies.stream()
                    .map(d -> OsvDependencyResult.unavailable(d.groupId(), d.artifactId(), d.version(), msg))
                    .toList();
            return new OsvBatchResult(results, true, List.of(msg));
        }
        return osvClient.queryDependencies(dependencies, deadline);
    }

    private MavenCentralOutcome lookupMavenCentralWithinDeadline(
            List<ParsedDependency> dependencies, Instant deadline) {
        if (dependencies == null || dependencies.isEmpty()) {
            return new MavenCentralOutcome(Map.of(), false, List.of());
        }

        Map<String, String> latestVersions = new LinkedHashMap<>();
        List<String> warnings = new ArrayList<>();
        boolean partialData = false;

        if (!clock.instant().isBefore(deadline)) {
            warnings.add("Overall 12s analysis deadline exceeded before Maven Central lookup.");
            return new MavenCentralOutcome(latestVersions, true, warnings);
        }

        Map<String, ParsedDependency> uniqueCoords = new LinkedHashMap<>();
        for (ParsedDependency dep : dependencies) {
            String key = coordinateKey(dep);
            if (!uniqueCoords.containsKey(key)) {
                if (uniqueCoords.size() >= osvProperties.maxDependencies()) {
                    warnings.add("Maven Central lookup cap (" + osvProperties.maxDependencies()
                            + " dependencies) reached; skipped " + key + ".");
                    partialData = true;
                    continue;
                }
                uniqueCoords.put(key, dep);
            }
        }

        if (uniqueCoords.isEmpty()) {
            return new MavenCentralOutcome(latestVersions, partialData, warnings);
        }

        if (osvProperties.maxConcurrency() <= 1 || uniqueCoords.size() == 1 || executorService == null) {
            for (Map.Entry<String, ParsedDependency> entry : uniqueCoords.entrySet()) {
                if (!clock.instant().isBefore(deadline)) {
                    warnings.add("Overall 12s analysis deadline exceeded during Maven Central lookup.");
                    partialData = true;
                    break;
                }
                MavenCentralMetadataResult result = mavenCentralClient.lookup(
                        entry.getValue().groupId(), entry.getValue().artifactId());
                if (recordMavenCentralResult(entry.getKey(), result, latestVersions, warnings)) {
                    partialData = true;
                }
            }
            return new MavenCentralOutcome(latestVersions, partialData, warnings);
        }

        Semaphore semaphore = new Semaphore(osvProperties.maxConcurrency());
        Map<String, CompletableFuture<MavenCentralMetadataResult>> futures = new LinkedHashMap<>();
        for (Map.Entry<String, ParsedDependency> entry : uniqueCoords.entrySet()) {
            String key = entry.getKey();
            ParsedDependency dep = entry.getValue();
            CompletableFuture<MavenCentralMetadataResult> future = CompletableFuture.supplyAsync(() -> {
                if (!clock.instant().isBefore(deadline)) {
                    return MavenCentralMetadataResult.unavailable(
                            key, "Overall 12s analysis deadline exceeded before Maven Central lookup for '" + key + "'.");
                }
                boolean acquired = false;
                try {
                    long remainingMs = Duration.between(clock.instant(), deadline).toMillis();
                    if (remainingMs <= 0 || !semaphore.tryAcquire(remainingMs, TimeUnit.MILLISECONDS)) {
                        return MavenCentralMetadataResult.unavailable(
                                key, "Overall 12s analysis deadline exceeded during Maven Central lookup for '" + key + "'.");
                    }
                    acquired = true;
                    if (!clock.instant().isBefore(deadline)) {
                        return MavenCentralMetadataResult.unavailable(
                                key, "Overall 12s analysis deadline exceeded during Maven Central lookup for '" + key + "'.");
                    }
                    return mavenCentralClient.lookup(dep.groupId(), dep.artifactId());
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return MavenCentralMetadataResult.unavailable(
                            key, "Maven Central lookup interrupted for '" + key + "'.");
                } finally {
                    if (acquired) {
                        semaphore.release();
                    }
                }
            }, executorService);
            futures.put(key, future);
        }

        for (Map.Entry<String, CompletableFuture<MavenCentralMetadataResult>> entry : futures.entrySet()) {
            String key = entry.getKey();
            CompletableFuture<MavenCentralMetadataResult> future = entry.getValue();
            long remainingMs = Math.max(0L, Duration.between(clock.instant(), deadline).toMillis());
            try {
                MavenCentralMetadataResult result = future.get(remainingMs, TimeUnit.MILLISECONDS);
                if (recordMavenCentralResult(key, result, latestVersions, warnings)) {
                    partialData = true;
                }
            } catch (TimeoutException e) {
                future.cancel(true);
                warnings.add("Overall 12s analysis deadline exceeded during Maven Central lookup for '" + key + "'.");
                partialData = true;
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                future.cancel(true);
                warnings.add("Maven Central lookup interrupted for '" + key + "'.");
                partialData = true;
            } catch (ExecutionException e) {
                warnings.add("Maven Central lookup failed for '" + key + "'.");
                partialData = true;
            }
        }

        return new MavenCentralOutcome(latestVersions, partialData, warnings);
    }

    private static boolean recordMavenCentralResult(
            String key,
            MavenCentralMetadataResult result,
            Map<String, String> latestVersions,
            List<String> warnings) {
        if (result == null) {
            warnings.add("Maven Central lookup unavailable for '" + key + "'.");
            return true;
        }
        if (result.status() == MavenCentralLookupStatus.FOUND) {
            latestVersions.put(key, result.latestStableVersion());
            return false;
        }
        if (hasText(result.warning())) {
            warnings.add(result.warning());
        } else {
            warnings.add("Maven Central lookup failed for '" + key + "'.");
        }
        return true;
    }

    private static String coordinateKey(ParsedDependency dep) {
        return dep.groupId() + ":" + dep.artifactId();
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private record MavenCentralOutcome(
            Map<String, String> latestVersions,
            boolean partialData,
            List<String> warnings) {
    }
}
