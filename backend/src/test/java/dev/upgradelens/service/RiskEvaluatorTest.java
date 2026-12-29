package dev.upgradelens.service;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.LocalDate;
import java.util.List;

import dev.upgradelens.client.EolLookupResult;
import dev.upgradelens.client.EolLookupStatus;
import dev.upgradelens.client.EolProduct;
import dev.upgradelens.client.OsvAffectedPackage;
import dev.upgradelens.client.OsvAffectedRange;
import dev.upgradelens.client.OsvDependencyResult;
import dev.upgradelens.client.OsvLookupStatus;
import dev.upgradelens.client.OsvVulnerabilityDetail;
import dev.upgradelens.model.AnalysisSummary;
import dev.upgradelens.model.DependencyFinding;
import dev.upgradelens.model.RiskLevel;
import dev.upgradelens.model.RuntimeComponent;
import dev.upgradelens.model.Severity;
import dev.upgradelens.model.VersionSource;
import dev.upgradelens.parser.ParsedDependency;
import org.junit.jupiter.api.Test;

class RiskEvaluatorTest {

    private static final LocalDate TODAY = LocalDate.of(2026, 12, 26);

    private final RiskEvaluator evaluator = new RiskEvaluator(new FixedVersionSelector());

    @Test
    void evaluatesRuntimeRiskPrecedenceAndMissingVersion() {
        EolLookupResult pastEol = new EolLookupResult(
                EolProduct.SPRING_BOOT, "2.7.14", EolLookupStatus.FOUND, "2.7", "2.7.18", "4.1.2",
                true, LocalDate.of(2023, 6, 30), false, null);
        RuntimeComponent red = evaluator.evaluateRuntime(EolProduct.SPRING_BOOT, "2.7.14", pastEol, TODAY);
        assertThat(red.risk()).isEqualTo(RiskLevel.RED);
        assertThat(red.isEol()).isTrue();
        assertThat(red.latestVersion()).isEqualTo("4.1.2");

        EolLookupResult withinSixMonths = new EolLookupResult(
                EolProduct.SPRING_BOOT, "3.5.0", EolLookupStatus.FOUND, "3.5", "3.5.16", "4.1.2",
                false, TODAY.plusMonths(6), false, null);
        RuntimeComponent orange = evaluator.evaluateRuntime(EolProduct.SPRING_BOOT, "3.5.0", withinSixMonths, TODAY);
        assertThat(orange.risk()).isEqualTo(RiskLevel.ORANGE);

        EolLookupResult healthy = new EolLookupResult(
                EolProduct.JAVA, "21", EolLookupStatus.FOUND, "21", "21.0.5", "25",
                false, TODAY.plusYears(2), true, null);
        RuntimeComponent green = evaluator.evaluateRuntime(EolProduct.JAVA, "21", healthy, TODAY);
        assertThat(green.risk()).isEqualTo(RiskLevel.GREEN);

        RuntimeComponent missing = evaluator.evaluateRuntime(EolProduct.JAVA, null, null, TODAY);
        assertThat(missing.currentVersion()).isNull();
        assertThat(missing.isEol()).isNull();
        assertThat(missing.eolDate()).isNull();
        assertThat(missing.risk()).isEqualTo(RiskLevel.UNKNOWN);

        EolLookupResult unavailable = EolLookupResult.unavailable(EolProduct.JAVA, "11", "404");
        RuntimeComponent unknown = evaluator.evaluateRuntime(EolProduct.JAVA, "11", unavailable, TODAY);
        assertThat(unknown.currentVersion()).isEqualTo("11");
        assertThat(unknown.isEol()).isNull();
        assertThat(unknown.eolDate()).isNull();
        assertThat(unknown.risk()).isEqualTo(RiskLevel.UNKNOWN);
    }

    @Test
    void evaluatesDependencyRiskPrecedenceMediumStaysGreenAndFailedLookupBecomesUnknown() {
        ParsedDependency log4j = dep("org.apache.logging.log4j", "log4j-core", "2.14.1", true, VersionSource.EXPLICIT);
        OsvVulnerabilityDetail critical = vuln("GHSA-crit", "CVE-2021-44228", Severity.CRITICAL,
                "pkg:maven/org.apache.logging.log4j/log4j-core", "2.17.1");
        OsvVulnerabilityDetail high = vuln("GHSA-high", "CVE-2021-45046", Severity.HIGH,
                "pkg:maven/org.apache.logging.log4j/log4j-core", "2.16.0");

        // Even if OSV result was truncated, CRITICAL still wins -> RED.
        DependencyFinding redFinding = evaluator.evaluateDependency(
                log4j, OsvDependencyResult.truncated(log4j.groupId(), log4j.artifactId(), log4j.version(),
                        List.of(critical, high), List.of("truncated")));
        assertThat(redFinding.risk()).isEqualTo(RiskLevel.RED);
        assertThat(redFinding.fixedVersion()).isEqualTo("2.17.1");
        assertThat(redFinding.vulnerabilities()).hasSize(2);
        assertThat(redFinding.vulnerabilities().get(0).cvssScore()).isNull();
        assertThat(redFinding.vulnerabilities().get(0).fixedVersion()).isEqualTo("2.17.1");

        // HIGH -> ORANGE
        ParsedDependency jackson = dep("com.fasterxml.jackson.core", "jackson-databind", "2.13.3", true, VersionSource.EXPLICIT);
        DependencyFinding orangeFinding = evaluator.evaluateDependency(
                jackson, OsvDependencyResult.found(jackson.groupId(), jackson.artifactId(), jackson.version(),
                        List.of(vuln("GHSA-jjjh", "CVE-2022-42003", Severity.HIGH,
                                "pkg:maven/com.fasterxml.jackson.core/jackson-databind", "2.13.4.2")),
                        false, List.of()));
        assertThat(orangeFinding.risk()).isEqualTo(RiskLevel.ORANGE);
        assertThat(orangeFinding.fixedVersion()).isEqualTo("2.13.4.2");

        // MEDIUM only -> GREEN
        ParsedDependency medDep = dep("com.example", "med-lib", "1.0.0", true, VersionSource.EXPLICIT);
        DependencyFinding medGreen = evaluator.evaluateDependency(
                medDep, OsvDependencyResult.found(medDep.groupId(), medDep.artifactId(), medDep.version(),
                        List.of(vuln("GHSA-med", "CVE-2024-0001", Severity.MEDIUM,
                                "pkg:maven/com.example/med-lib", "0.9.0")),
                        false, List.of()));
        assertThat(medGreen.risk()).isEqualTo(RiskLevel.GREEN);
        // Downgrade candidate 0.9.0 must be rejected on both dependency and per-vulnerability level
        assertThat(medGreen.fixedVersion()).isNull();
        assertThat(medGreen.vulnerabilities().get(0).fixedVersion()).isNull();

        // Failed lookup -> UNKNOWN
        ParsedDependency failedDep = dep("com.example", "fail-lib", "1.0.0", true, VersionSource.EXPLICIT);
        DependencyFinding failedUnknown = evaluator.evaluateDependency(
                failedDep, OsvDependencyResult.unavailable("com.example", "fail-lib", "1.0.0", "timeout"));
        assertThat(failedUnknown.risk()).isEqualTo(RiskLevel.UNKNOWN);
        assertThat(failedUnknown.reasons()).isNotEmpty();

        // Unresolved version -> UNKNOWN
        ParsedDependency unresolved = dep("com.example", "unresolved-lib", null, false, VersionSource.UNRESOLVED);
        DependencyFinding unresolvedUnknown = evaluator.evaluateDependency(
                unresolved, OsvDependencyResult.skipped("com.example", "unresolved-lib", null, "unresolved"));
        assertThat(unresolvedUnknown.risk()).isEqualTo(RiskLevel.UNKNOWN);
        assertThat(unresolvedUnknown.versionResolved()).isFalse();
    }

    @Test
    void sortsDependenciesAndCountsSummaryForDependenciesOnly() {
        DependencyFinding u1 = evaluator.evaluateDependency(
                dep("z.group", "art", null, false, VersionSource.UNRESOLVED),
                OsvDependencyResult.skipped("z.group", "art", null, "unresolved"));
        DependencyFinding g2 = evaluator.evaluateDependency(
                dep("b.group", "art", "1.0.0", true, VersionSource.EXPLICIT),
                OsvDependencyResult.clean("b.group", "art", "1.0.0"));
        DependencyFinding g1 = evaluator.evaluateDependency(
                dep("a.group", "art", "1.0.0", true, VersionSource.EXPLICIT),
                OsvDependencyResult.clean("a.group", "art", "1.0.0"));
        DependencyFinding o1 = evaluator.evaluateDependency(
                dep("c.group", "art", "1.0.0", true, VersionSource.EXPLICIT),
                OsvDependencyResult.found("c.group", "art", "1.0.0",
                        List.of(vuln("GHSA-h", "CVE-1", Severity.HIGH, "pkg:maven/c.group/art", "1.1.0")),
                        false, List.of()));
        DependencyFinding r1 = evaluator.evaluateDependency(
                dep("d.group", "art", "1.0.0", true, VersionSource.EXPLICIT),
                OsvDependencyResult.found("d.group", "art", "1.0.0",
                        List.of(
                                vuln("GHSA-c1", "CVE-2", Severity.CRITICAL, "pkg:maven/d.group/art", "2.0.0"),
                                vuln("GHSA-m1", "CVE-3", Severity.MEDIUM, "pkg:maven/d.group/art", "1.5.0")),
                        false, List.of()));

        List<DependencyFinding> sorted = evaluator.sortDependencies(List.of(u1, g2, o1, g1, r1));
        assertThat(sorted).extracting(DependencyFinding::risk)
                .containsExactly(RiskLevel.RED, RiskLevel.ORANGE, RiskLevel.GREEN, RiskLevel.GREEN, RiskLevel.UNKNOWN);
        assertThat(sorted.get(2).groupId()).isEqualTo("a.group");
        assertThat(sorted.get(3).groupId()).isEqualTo("b.group");

        AnalysisSummary summary = evaluator.summarize(sorted);
        assertThat(summary.totalDependencies()).isEqualTo(5);
        assertThat(summary.red()).isEqualTo(1);
        assertThat(summary.orange()).isEqualTo(1);
        assertThat(summary.green()).isEqualTo(2);
        assertThat(summary.unknown()).isEqualTo(1);
        assertThat(summary.totalVulnerabilities()).isEqualTo(3);
    }

    @Test
    void setsLatestStableVersionAndMajorVersionBehindWithoutChangingRisk() {
        ParsedDependency behind = dep("org.apache.commons", "commons-text", "1.9", true, VersionSource.EXPLICIT);
        DependencyFinding behindFinding = evaluator.evaluateDependency(
                behind, OsvDependencyResult.clean("org.apache.commons", "commons-text", "1.9"), "2.1.0");
        assertThat(behindFinding.latestStableVersion()).isEqualTo("2.1.0");
        assertThat(behindFinding.majorVersionBehind()).isTrue();
        assertThat(behindFinding.risk()).isEqualTo(RiskLevel.GREEN);

        ParsedDependency sameMajor = dep("com.fasterxml.jackson.core", "jackson-databind", "2.13.3", true, VersionSource.EXPLICIT);
        DependencyFinding sameMajorFinding = evaluator.evaluateDependency(
                sameMajor, OsvDependencyResult.clean("com.fasterxml.jackson.core", "jackson-databind", "2.13.3"), "2.18.2");
        assertThat(sameMajorFinding.latestStableVersion()).isEqualTo("2.18.2");
        assertThat(sameMajorFinding.majorVersionBehind()).isFalse();

        DependencyFinding nullLatestFinding = evaluator.evaluateDependency(
                sameMajor, OsvDependencyResult.clean("com.fasterxml.jackson.core", "jackson-databind", "2.13.3"), null);
        assertThat(nullLatestFinding.latestStableVersion()).isNull();
        assertThat(nullLatestFinding.majorVersionBehind()).isFalse();

        ParsedDependency unresolved = dep("com.example", "managed", null, false, VersionSource.UNRESOLVED);
        DependencyFinding unresolvedFinding = evaluator.evaluateDependency(
                unresolved, OsvDependencyResult.skipped("com.example", "managed", null, "unresolved"), "3.0.0");
        assertThat(unresolvedFinding.latestStableVersion()).isEqualTo("3.0.0");
        assertThat(unresolvedFinding.majorVersionBehind()).isFalse();
        assertThat(unresolvedFinding.risk()).isEqualTo(RiskLevel.UNKNOWN);
    }

    private static ParsedDependency dep(String groupId, String artifactId, String version, boolean resolved, VersionSource source) {
        return new ParsedDependency(groupId, artifactId, version, resolved, source, "compile", false);
    }

    private static OsvVulnerabilityDetail vuln(String id, String alias, Severity severity, String purl, String fixed) {
        OsvAffectedPackage pkg = new OsvAffectedPackage(
                "Maven", null, purl,
                List.of(new OsvAffectedRange("ECOSYSTEM", List.of(new OsvAffectedRange.OsvRangeEvent(null, fixed, null)))),
                List.of());
        return new OsvVulnerabilityDetail(
                id, List.of(alias), "Summary " + id, severity, null, List.of(pkg), List.of(),
                "https://osv.dev/vulnerability/" + id);
    }
}
