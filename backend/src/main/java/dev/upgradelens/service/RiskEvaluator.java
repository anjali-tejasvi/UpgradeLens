package dev.upgradelens.service;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import dev.upgradelens.client.EolLookupResult;
import dev.upgradelens.client.EolLookupStatus;
import dev.upgradelens.client.EolProduct;
import dev.upgradelens.client.OsvDependencyResult;
import dev.upgradelens.client.OsvLookupStatus;
import dev.upgradelens.client.OsvVulnerabilityDetail;
import dev.upgradelens.model.AnalysisSummary;
import dev.upgradelens.model.DependencyFinding;
import dev.upgradelens.model.FixFirstItem;
import dev.upgradelens.model.RiskLevel;
import dev.upgradelens.model.RuntimeComponent;
import dev.upgradelens.model.Severity;
import dev.upgradelens.model.Vulnerability;
import dev.upgradelens.parser.ParsedDependency;
import org.springframework.stereotype.Component;

/**
 * Evaluates runtime and dependency risk levels according to SPEC.md section 6 strict precedence:
 * RED -> ORANGE -> GREEN -> UNKNOWN.
 */
@Component
public class RiskEvaluator {

    private static final String EOL_SOURCE = "endoflife.date";
    private static final int ORANGE_RUNWAY_MONTHS = 6;
    private static final Pattern MAJOR_VERSION_PATTERN = Pattern.compile("^(\\d+)(?:[._+-].*)?$");

    private static final Comparator<DependencyFinding> DEPENDENCY_ORDER =
            Comparator.comparing(DependencyFinding::risk)
                    .thenComparing(DependencyFinding::groupId, Comparator.nullsLast(String::compareTo))
                    .thenComparing(DependencyFinding::artifactId, Comparator.nullsLast(String::compareTo));

    private final FixedVersionSelector fixedVersionSelector;

    public RiskEvaluator(FixedVersionSelector fixedVersionSelector) {
        this.fixedVersionSelector = fixedVersionSelector;
    }

    public RuntimeComponent evaluateRuntime(
            EolProduct product,
            String detectedVersion,
            EolLookupResult eolResult,
            LocalDate today) {
        Objects.requireNonNull(product, "product must not be null");
        Objects.requireNonNull(today, "today must not be null");

        String latestTarget = eolResult != null ? eolResult.latestSupportedTarget() : null;

        if (detectedVersion == null || detectedVersion.isBlank()) {
            return new RuntimeComponent(
                    product.id(),
                    null,
                    latestTarget,
                    null,
                    null,
                    EOL_SOURCE,
                    RiskLevel.UNKNOWN,
                    "Not detected in pom.xml.");
        }

        if (eolResult == null
                || eolResult.status() == EolLookupStatus.UNAVAILABLE
                || eolResult.status() == EolLookupStatus.UNKNOWN_CYCLE) {
            String notes = eolResult != null && eolResult.warning() != null
                    ? eolResult.warning()
                    : "EOL status unavailable from endoflife.date.";
            return new RuntimeComponent(
                    product.id(),
                    detectedVersion,
                    latestTarget,
                    null,
                    null,
                    EOL_SOURCE,
                    RiskLevel.UNKNOWN,
                    notes);
        }

        LocalDate eolDate = eolResult.eolDate();
        Boolean isEol = eolResult.isEol();
        String latestVersion = latestTarget != null ? latestTarget : eolResult.latestVersion();

        RiskLevel risk;
        String notes;
        if (Boolean.TRUE.equals(isEol) || (eolDate != null && !eolDate.isAfter(today))) {
            risk = RiskLevel.RED;
            notes = eolDate != null
                    ? "OSS support ended on " + eolDate + "; upgrade recommended."
                    : "OSS support ended; upgrade recommended.";
        } else if (eolDate != null && !eolDate.isAfter(today.plusMonths(ORANGE_RUNWAY_MONTHS))) {
            risk = RiskLevel.ORANGE;
            notes = "OSS support ends within 6 months (" + eolDate + ").";
        } else if (Boolean.FALSE.equals(isEol)) {
            risk = RiskLevel.GREEN;
            notes = eolDate != null
                    ? "OSS support active until " + eolDate + "."
                    : "OSS support active.";
        } else {
            risk = RiskLevel.UNKNOWN;
            notes = eolResult.warning() != null ? eolResult.warning() : "OSS EOL status unknown.";
        }

        return new RuntimeComponent(
                product.id(),
                detectedVersion,
                latestVersion,
                isEol,
                eolDate,
                EOL_SOURCE,
                risk,
                notes);
    }

    public DependencyFinding evaluateDependency(ParsedDependency dep, OsvDependencyResult osvResult) {
        return evaluateDependency(dep, osvResult, null);
    }

    public DependencyFinding evaluateDependency(
            ParsedDependency dep, OsvDependencyResult osvResult, String latestStableVersion) {
        Objects.requireNonNull(dep, "dep must not be null");

        List<OsvVulnerabilityDetail> rawVulns =
                osvResult != null ? osvResult.vulnerabilities() : List.of();

        boolean hasCritical = false;
        boolean hasHigh = false;
        boolean hasMediumOrLow = false;
        List<String> criticalLabels = new ArrayList<>();
        List<String> highLabels = new ArrayList<>();

        List<Vulnerability> vulnerabilities = new ArrayList<>(rawVulns.size());
        for (OsvVulnerabilityDetail detail : rawVulns) {
            Severity severity = detail.severity() != null ? detail.severity() : Severity.UNKNOWN;
            String label = !detail.aliases().isEmpty() ? detail.aliases().get(0) : detail.id();
            if (severity == Severity.CRITICAL) {
                hasCritical = true;
                criticalLabels.add("CRITICAL CVE (" + label + ")");
            } else if (severity == Severity.HIGH) {
                hasHigh = true;
                highLabels.add("HIGH CVE (" + label + ")");
            } else if (severity == Severity.MEDIUM || severity == Severity.LOW) {
                hasMediumOrLow = true;
            }

            String perVulnFixed = dep.versionResolved()
                    ? fixedVersionSelector
                            .selectForVulnerability(dep.groupId(), dep.artifactId(), dep.version(), detail)
                            .orElse(null)
                    : null;

            vulnerabilities.add(new Vulnerability(
                    detail.id(),
                    detail.aliases(),
                    severity,
                    null,
                    detail.summary(),
                    perVulnFixed,
                    detail.url()));
        }

        boolean lookupIncomplete = !dep.versionResolved()
                || osvResult == null
                || osvResult.status() == OsvLookupStatus.SKIPPED
                || osvResult.status() == OsvLookupStatus.UNAVAILABLE
                || osvResult.status() == OsvLookupStatus.TRUNCATED
                || osvResult.partialData();

        RiskLevel risk;
        List<String> reasons = new ArrayList<>();
        if (hasCritical) {
            risk = RiskLevel.RED;
            reasons.addAll(criticalLabels);
            reasons.addAll(highLabels);
        } else if (hasHigh) {
            risk = RiskLevel.ORANGE;
            reasons.addAll(highLabels);
        } else if (lookupIncomplete) {
            risk = RiskLevel.UNKNOWN;
            if (!dep.versionResolved()) {
                reasons.add("Dependency version is unresolved (" + dep.versionSource() + ") or coordinates are invalid.");
            } else if (osvResult == null || osvResult.status() == OsvLookupStatus.UNAVAILABLE) {
                reasons.add("OSV vulnerability lookup failed or timed out.");
            } else if (osvResult.status() == OsvLookupStatus.SKIPPED) {
                reasons.add("OSV vulnerability lookup was skipped.");
            } else {
                reasons.add("OSV vulnerability lookup was truncated or incomplete.");
            }
        } else {
            risk = RiskLevel.GREEN;
            if (hasMediumOrLow || !vulnerabilities.isEmpty()) {
                reasons.add("No CRITICAL/HIGH vulnerabilities reported (only lower-severity advisories).");
            } else {
                reasons.add("No CRITICAL/HIGH CVEs reported by OSV.");
            }
        }

        String fixedVersion = null;
        String fixNote = null;
        if (dep.versionResolved() && !rawVulns.isEmpty()) {
            FixedVersionSelector.FixSelection selection = fixedVersionSelector.select(
                    dep.groupId(), dep.artifactId(), dep.version(), rawVulns);
            fixedVersion = selection.fixedVersion();
            fixNote = selection.fixNote();
        }

        boolean majorVersionBehind = isMajorVersionBehind(
                dep.versionResolved() ? dep.version() : null, latestStableVersion);

        return new DependencyFinding(
                dep.groupId(),
                dep.artifactId(),
                dep.version(),
                dep.versionResolved(),
                dep.versionSource(),
                dep.scope(),
                dep.optional(),
                risk,
                reasons,
                fixedVersion,
                fixNote,
                vulnerabilities,
                latestStableVersion,
                majorVersionBehind);
    }

    static boolean isMajorVersionBehind(String currentVersion, String latestStableVersion) {
        Integer currentMajor = parseMajor(currentVersion);
        Integer latestMajor = parseMajor(latestStableVersion);
        return currentMajor != null && latestMajor != null && latestMajor > currentMajor;
    }

    private static Integer parseMajor(String version) {
        if (version == null || version.isBlank()) {
            return null;
        }
        Matcher matcher = MAJOR_VERSION_PATTERN.matcher(version.trim());
        if (!matcher.matches()) {
            return null;
        }
        try {
            return Integer.parseInt(matcher.group(1));
        } catch (NumberFormatException e) {
            return null;
        }
    }

    public List<DependencyFinding> sortDependencies(List<DependencyFinding> findings) {
        if (findings == null || findings.isEmpty()) {
            return List.of();
        }
        return findings.stream()
                .sorted(DEPENDENCY_ORDER)
                .toList();
    }

    public AnalysisSummary summarize(List<DependencyFinding> findings) {
        if (findings == null || findings.isEmpty()) {
            return new AnalysisSummary(0, 0, 0, 0, 0, 0);
        }
        int red = 0;
        int orange = 0;
        int green = 0;
        int unknown = 0;
        int totalVulns = 0;
        for (DependencyFinding finding : findings) {
            switch (finding.risk()) {
                case RED -> red++;
                case ORANGE -> orange++;
                case GREEN -> green++;
                case UNKNOWN -> unknown++;
            }
            totalVulns += finding.vulnerabilities().size();
        }
        return new AnalysisSummary(findings.size(), red, orange, green, unknown, totalVulns);
    }

    /**
     * Selects up to 5 priority dependencies in order: RED first, then majorVersionBehind=true,
     * then remaining ORANGE findings. Preserves existing report order within each group and
     * excludes GREEN and UNKNOWN findings.
     */
    public List<FixFirstItem> selectFixFirst(List<DependencyFinding> sortedFindings) {
        if (sortedFindings == null || sortedFindings.isEmpty()) {
            return List.of();
        }
        int maxItems = 5;
        List<FixFirstItem> result = new ArrayList<>(maxItems);

        // 1. RED findings
        for (DependencyFinding dep : sortedFindings) {
            if (result.size() >= maxItems) {
                return List.copyOf(result);
            }
            if (dep.risk() == RiskLevel.RED) {
                result.add(toFixFirstItem(dep, false));
            }
        }

        // 2. majorVersionBehind=true (excluding RED already added, and excluding GREEN/UNKNOWN)
        for (DependencyFinding dep : sortedFindings) {
            if (result.size() >= maxItems) {
                return List.copyOf(result);
            }
            if (dep.risk() == RiskLevel.ORANGE && dep.majorVersionBehind()) {
                result.add(toFixFirstItem(dep, true));
            }
        }

        // 3. Remaining ORANGE findings
        for (DependencyFinding dep : sortedFindings) {
            if (result.size() >= maxItems) {
                return List.copyOf(result);
            }
            if (dep.risk() == RiskLevel.ORANGE && !dep.majorVersionBehind()) {
                result.add(toFixFirstItem(dep, false));
            }
        }

        return List.copyOf(result);
    }

    private static FixFirstItem toFixFirstItem(DependencyFinding dep, boolean highlightMajorBehind) {
        String dependency = dep.groupId() + ":" + dep.artifactId();
        String reason;
        if (highlightMajorBehind && dep.latestStableVersion() != null) {
            reason = "Major version behind — latest stable is " + dep.latestStableVersion();
        } else if (!dep.reasons().isEmpty()) {
            reason = dep.reasons().get(0);
        } else if (dep.majorVersionBehind() && dep.latestStableVersion() != null) {
            reason = "Major version behind — latest stable is " + dep.latestStableVersion();
        } else {
            reason = dep.risk() == RiskLevel.RED ? "Critical risk" : "High risk";
        }
        return new FixFirstItem(dependency, dep.version(), dep.latestStableVersion(), dep.risk(), reason);
    }
}
