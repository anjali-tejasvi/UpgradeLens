package dev.upgradelens.service;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import dev.upgradelens.client.EndOfLifeClient;
import dev.upgradelens.client.EolLookupResult;
import dev.upgradelens.client.EolLookupStatus;
import dev.upgradelens.client.EolProduct;
import dev.upgradelens.client.OsvBatchResult;
import dev.upgradelens.client.OsvClient;
import dev.upgradelens.client.OsvDependencyResult;
import dev.upgradelens.client.OsvLookupStatus;
import dev.upgradelens.config.OsvProperties;
import dev.upgradelens.model.AnalysisReport;
import dev.upgradelens.model.AnalysisSummary;
import dev.upgradelens.model.DependencyFinding;
import dev.upgradelens.model.RoadmapStep;
import dev.upgradelens.model.RuntimeComponent;
import dev.upgradelens.model.RuntimeSection;
import dev.upgradelens.parser.ParsedDependency;
import dev.upgradelens.parser.ParsedPom;
import dev.upgradelens.parser.PomExtractor;
import org.springframework.stereotype.Service;

/**
 * Orchestrates POM parsing, EOL &amp; OSV lookups within the overall 12-second deadline,
 * risk evaluation, dependency sorting, summary counting, and roadmap generation.
 */
@Service
public class AnalysisService {

    public static final int MAX_POM_XML_BYTES = 512 * 1024;

    private final PomExtractor pomExtractor;
    private final EndOfLifeClient endOfLifeClient;
    private final OsvClient osvClient;
    private final RiskEvaluator riskEvaluator;
    private final RoadmapBuilder roadmapBuilder;
    private final OsvProperties osvProperties;
    private final Clock clock;

    public AnalysisService(
            PomExtractor pomExtractor,
            EndOfLifeClient endOfLifeClient,
            OsvClient osvClient,
            RiskEvaluator riskEvaluator,
            RoadmapBuilder roadmapBuilder,
            OsvProperties osvProperties,
            Clock clock) {
        this.pomExtractor = pomExtractor;
        this.endOfLifeClient = endOfLifeClient;
        this.osvClient = osvClient;
        this.riskEvaluator = riskEvaluator;
        this.roadmapBuilder = roadmapBuilder;
        this.osvProperties = osvProperties;
        this.clock = clock;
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
            rawFindings.add(riskEvaluator.evaluateDependency(dep, osvResult));
        }

        List<DependencyFinding> sortedFindings = riskEvaluator.sortDependencies(rawFindings);
        AnalysisSummary summary = riskEvaluator.summarize(sortedFindings);
        List<RoadmapStep> roadmap = roadmapBuilder.build(javaComponent, bootComponent, sortedFindings);

        return new AnalysisReport(
                clock.instant(),
                partialData,
                List.copyOf(warnings),
                new RuntimeSection(javaComponent, bootComponent),
                summary,
                sortedFindings,
                roadmap);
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

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }
}
