package dev.upgradelens.service;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;

import dev.upgradelens.client.OsvAffectedPackage;
import dev.upgradelens.client.OsvAffectedRange;
import dev.upgradelens.client.OsvVulnerabilityDetail;
import dev.upgradelens.model.Severity;
import org.junit.jupiter.api.Test;

class FixedVersionSelectorTest {

    private final FixedVersionSelector selector = new FixedVersionSelector();

    @Test
    void selectsSmallestValidFixPreferringSameMajorLine() {
        OsvVulnerabilityDetail vuln = vulnWithFixes(
                "GHSA-1",
                "pkg:maven/com.fasterxml.jackson.core/jackson-databind",
                "3.0.0", "2.14.0", "2.13.4.2");

        FixedVersionSelector.FixSelection result = selector.select(
                "com.fasterxml.jackson.core", "jackson-databind", "2.13.3", List.of(vuln));

        assertThat(result.fixedVersion()).isEqualTo("2.13.4.2");
        assertThat(result.fixNote()).isNull();
    }

    @Test
    void rejectsEqualAndDowngradeCandidates() {
        OsvVulnerabilityDetail vuln = vulnWithFixes(
                "GHSA-downgrade",
                "pkg:maven/com.fasterxml.jackson.core/jackson-databind",
                "2.12.7.1", "2.13.3");

        FixedVersionSelector.FixSelection result = selector.select(
                "com.fasterxml.jackson.core", "jackson-databind", "2.13.3", List.of(vuln));

        assertThat(result.fixedVersion()).isNull();
        assertThat(result.fixNote()).contains("no higher stable fix");
    }

    @Test
    void filtersOutPreReleasesAndReturnsFixNoteWhenOnlyPreReleasesExist() {
        OsvVulnerabilityDetail withStable = vulnWithFixes(
                "GHSA-stable",
                "pkg:maven/com.example/lib",
                "1.2.0-alpha1", "1.2.0-beta.2", "1.2.0-RC1", "1.2.0-M1", "1.2.0-SNAPSHOT", "1.2.1");
        assertThat(selector.select("com.example", "lib", "1.1.0", List.of(withStable)).fixedVersion())
                .isEqualTo("1.2.1");

        OsvVulnerabilityDetail preReleaseOnly = vulnWithFixes(
                "GHSA-pre",
                "pkg:maven/com.example/lib",
                "2.0.0-alpha", "2.0.0-beta2.patch", "2.0.0-RC1", "2.0.0-SNAPSHOT");
        FixedVersionSelector.FixSelection noStable =
                selector.select("com.example", "lib", "1.9.0", List.of(preReleaseOnly));
        assertThat(noStable.fixedVersion()).isNull();
        assertThat(noStable.fixNote()).contains("pre-release");

        // Common stable Maven qualifiers like -jre and .Final are NOT excluded.
        OsvVulnerabilityDetail jreQualifier = vulnWithFixes(
                "GHSA-jre",
                "pkg:maven/com.google.guava/guava",
                "32.0.0-jre");
        assertThat(selector.select("com.google.guava", "guava", "31.1-jre", List.of(jreQualifier)).fixedVersion())
                .isEqualTo("32.0.0-jre");
    }

    @Test
    void usesMavenComparableVersionOrderingSo110IsNewerThan19() {
        OsvVulnerabilityDetail vuln = vulnWithFixes(
                "GHSA-order",
                "pkg:maven/com.example/core",
                "1.10.0", "1.9.5", "1.9.10");

        assertThat(selector.select("com.example", "core", "1.9.2", List.of(vuln)).fixedVersion())
                .isEqualTo("1.9.5");
        assertThat(selector.select("com.example", "core", "1.9.5", List.of(vuln)).fixedVersion())
                .isEqualTo("1.9.10");
        assertThat(selector.select("com.example", "core", "1.9.10", List.of(vuln)).fixedVersion())
                .isEqualTo("1.10.0");
    }

    @Test
    void selectsMaximumFixAcrossMultipleVulnerabilitiesOrNullIfAnyLacksFix() {
        OsvVulnerabilityDetail vuln1 = vulnWithFixes("GHSA-1", "pkg:maven/com.example/app@1.0.0", "1.2.0");
        OsvVulnerabilityDetail vuln2 = vulnWithFixes("GHSA-2", "pkg:maven/com.example/app", "1.5.0");
        OsvVulnerabilityDetail vulnNoFix = vulnWithFixes("GHSA-3", "pkg:maven/com.example/app", "0.9.0");

        FixedVersionSelector.FixSelection combined =
                selector.select("com.example", "app", "1.0.0", List.of(vuln1, vuln2));
        assertThat(combined.fixedVersion()).isEqualTo("1.5.0");
        assertThat(combined.fixNote()).isNull();

        FixedVersionSelector.FixSelection incomplete =
                selector.select("com.example", "app", "1.0.0", List.of(vuln1, vulnNoFix));
        assertThat(incomplete.fixedVersion()).isNull();
        assertThat(incomplete.fixNote()).contains("no higher stable fix");
    }

    @Test
    void ignoresNonMatchingPurlsAndSupportsExactMavenNameFallback() {
        assertThat(selector.select("com.example", "app", "1.0.0", List.of()))
                .isEqualTo(new FixedVersionSelector.FixSelection(null, null));

        OsvVulnerabilityDetail otherPackage = vulnWithFixes(
                "GHSA-other", "pkg:maven/com.other/different-artifact", "2.0.0");
        FixedVersionSelector.FixSelection result =
                selector.select("com.example", "app", "1.0.0", List.of(otherPackage));
        assertThat(result.fixedVersion()).isNull();
        assertThat(result.fixNote()).contains("no higher stable fix");

        OsvVulnerabilityDetail otherVersionPurl = vulnWithFixes(
                "GHSA-other-ver", "pkg:maven/com.example/app@0.9.0", "2.0.0");
        assertThat(selector.select("com.example", "app", "1.0.0", List.of(otherVersionPurl)).fixedVersion())
                .isNull();

        OsvAffectedPackage nameOnlyPkg = new OsvAffectedPackage(
                "Maven",
                "com.example:app",
                null,
                List.of(new OsvAffectedRange("ECOSYSTEM", List.of(new OsvAffectedRange.OsvRangeEvent(null, "1.4.0", null)))),
                List.of());
        OsvVulnerabilityDetail nameOnlyVuln = new OsvVulnerabilityDetail(
                "GHSA-name-only", List.of(), "Test advisory", Severity.HIGH, null,
                List.of(nameOnlyPkg), List.of(), "https://osv.dev/vulnerability/GHSA-name-only");
        assertThat(selector.select("com.example", "app", "1.0.0", List.of(nameOnlyVuln)).fixedVersion())
                .isEqualTo("1.4.0");
    }

    @Test
    void prefersSameFlavourSuffixOverDifferentFlavourAndFallsBackWhenUnavailable() {
        // 31.1-jre prefers -jre over -android even when -android sorts lower or shares major.
        OsvVulnerabilityDetail mixedFlavours = vulnWithFixes(
                "GHSA-guava-1",
                "pkg:maven/com.google.guava/guava",
                "32.0.0-android", "32.0.0-jre", "31.1.1-android");
        assertThat(selector.select("com.google.guava", "guava", "31.1-jre", List.of(mixedFlavours)).fixedVersion())
                .isEqualTo("32.0.0-jre");

        // Within same-flavour candidates, still prefers same major line.
        OsvVulnerabilityDetail sameMajorAndHigher = vulnWithFixes(
                "GHSA-guava-2",
                "pkg:maven/com.google.guava/guava",
                "33.7.2-android", "33.7.2-jre", "31.2-jre");
        assertThat(selector.select("com.google.guava", "guava", "31.1-jre", List.of(sameMajorAndHigher)).fixedVersion())
                .isEqualTo("31.2-jre");

        // Falls back to existing behaviour when no same-flavour candidate exists.
        OsvVulnerabilityDetail androidOnly = vulnWithFixes(
                "GHSA-guava-3",
                "pkg:maven/com.google.guava/guava",
                "33.7.2-android");
        assertThat(selector.select("com.google.guava", "guava", "31.1-jre", List.of(androidOnly)).fixedVersion())
                .isEqualTo("33.7.2-android");

        // Still never downgrades or selects the same version even when flavour matches.
        OsvVulnerabilityDetail downgradeSameFlavour = vulnWithFixes(
                "GHSA-guava-4",
                "pkg:maven/com.google.guava/guava",
                "31.0-jre", "31.1-jre");
        FixedVersionSelector.FixSelection noFix =
                selector.select("com.google.guava", "guava", "31.1-jre", List.of(downgradeSameFlavour));
        assertThat(noFix.fixedVersion()).isNull();
        assertThat(noFix.fixNote()).contains("no higher stable fix");
    }

    private static OsvVulnerabilityDetail vulnWithFixes(String id, String purl, String... fixedVersions) {
        List<OsvAffectedRange.OsvRangeEvent> events = java.util.Arrays.stream(fixedVersions)
                .map(v -> new OsvAffectedRange.OsvRangeEvent(null, v, null))
                .toList();
        OsvAffectedPackage pkg = new OsvAffectedPackage(
                "Maven", null, purl, List.of(new OsvAffectedRange("ECOSYSTEM", events)), List.of());
        return new OsvVulnerabilityDetail(
                id, List.of(), "Test advisory", Severity.HIGH, null, List.of(pkg), List.of(),
                "https://osv.dev/vulnerability/" + id);
    }
}
