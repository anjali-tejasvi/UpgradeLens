package dev.upgradelens.service;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import dev.upgradelens.client.OsvAffectedPackage;
import dev.upgradelens.client.OsvAffectedRange;
import dev.upgradelens.client.OsvVulnerabilityDetail;
import org.apache.maven.artifact.versioning.ComparableVersion;
import org.springframework.stereotype.Component;

/**
 * Pure, HTTP-free selector that chooses a non-downgrade stable fixed version from OSV advisories
 * using Maven {@link ComparableVersion} ordering.
 */
@Component
public class FixedVersionSelector {

    private static final Pattern PRE_RELEASE_PATTERN = Pattern.compile(
            "(?:^|[._-])(?:(?:alpha|beta|milestone|rc|cr|snapshot|ea|preview|pre|dev)\\d*(?:[._-].*)?|(?:a|b|m)\\d+(?:[._-].*)?)$",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern MAJOR_VERSION_PATTERN = Pattern.compile("^(\\d+)(?:[._+-].*)?$");
    private static final Pattern FLAVOUR_SUFFIX_PATTERN = Pattern.compile("^\\d+(?:\\.\\d+)*-([A-Za-z][A-Za-z0-9_-]*)$");
    private static final Pattern WHITESPACE_PATTERN = Pattern.compile(".*\\s+.*");

    /**
     * Selects the dependency-level fixed version across all reported vulnerabilities.
     *
     * <p>Per advisory: prefers the lowest valid higher stable fix in the same major line,
     * else the lowest valid higher stable fix overall. Across multiple advisories: takes the
     * maximum chosen fix. If any advisory lacks a valid higher stable fix, returns
     * {@code fixedVersion = null} with an explanatory {@code fixNote}.
     */
    public FixSelection select(
            String groupId,
            String artifactId,
            String currentVersion,
            List<OsvVulnerabilityDetail> vulnerabilities) {
        if (vulnerabilities == null || vulnerabilities.isEmpty()) {
            return new FixSelection(null, null);
        }
        if (groupId == null || groupId.isBlank()
                || artifactId == null || artifactId.isBlank()
                || !isConcreteVersion(currentVersion)) {
            return new FixSelection(
                    null,
                    "Cannot determine a safe fixed version without valid coordinates and a concrete current version.");
        }

        ComparableVersion current = new ComparableVersion(currentVersion.trim());
        String currentMajor = extractMajor(currentVersion.trim());

        List<String> chosenFixes = new ArrayList<>();
        boolean sawPreReleaseOnly = false;
        int missingFixCount = 0;

        for (OsvVulnerabilityDetail vulnerability : vulnerabilities) {
            CandidateResult perVuln = evaluateVulnerability(groupId, artifactId, currentVersion.trim(), current, currentMajor, vulnerability);
            if (perVuln.fixedVersion() != null) {
                chosenFixes.add(perVuln.fixedVersion());
            } else {
                missingFixCount++;
                if (perVuln.preReleaseOnly()) {
                    sawPreReleaseOnly = true;
                }
            }
        }

        if (missingFixCount > 0) {
            String note = sawPreReleaseOnly
                    ? "At least one advisory has no higher stable fix version available (only pre-release candidates were found)."
                    : "At least one advisory has no higher stable fix version available for "
                            + groupId + ":" + artifactId + " above " + currentVersion.trim() + ".";
            return new FixSelection(null, note);
        }

        String highestFix = chosenFixes.stream()
                .max(Comparator.comparing(ComparableVersion::new))
                .orElse(null);
        return new FixSelection(highestFix, null);
    }

    /**
     * Selects the best non-downgrade stable fixed version for a single advisory.
     */
    public Optional<String> selectForVulnerability(
            String groupId,
            String artifactId,
            String currentVersion,
            OsvVulnerabilityDetail vulnerability) {
        if (vulnerability == null
                || groupId == null || groupId.isBlank()
                || artifactId == null || artifactId.isBlank()
                || !isConcreteVersion(currentVersion)) {
            return Optional.empty();
        }
        String trimmedCurrent = currentVersion.trim();
        ComparableVersion current = new ComparableVersion(trimmedCurrent);
        String currentMajor = extractMajor(trimmedCurrent);
        return Optional.ofNullable(
                evaluateVulnerability(groupId, artifactId, trimmedCurrent, current, currentMajor, vulnerability)
                        .fixedVersion());
    }

    private CandidateResult evaluateVulnerability(
            String groupId,
            String artifactId,
            String currentVersion,
            ComparableVersion current,
            String currentMajor,
            OsvVulnerabilityDetail vulnerability) {
        if (vulnerability == null || vulnerability.affected().isEmpty()) {
            return new CandidateResult(null, false);
        }

        String versionedPurl = "pkg:maven/" + groupId + "/" + artifactId + "@" + currentVersion;
        String unversionedPurl = "pkg:maven/" + groupId + "/" + artifactId;

        List<String> higherStable = new ArrayList<>();
        boolean sawHigherPreRelease = false;

        for (OsvAffectedPackage pkg : vulnerability.affected()) {
            if (!matchesMavenPackage(pkg, groupId, artifactId, versionedPurl, unversionedPurl)) {
                continue;
            }
            for (OsvAffectedRange range : pkg.ranges()) {
                for (OsvAffectedRange.OsvRangeEvent event : range.events()) {
                    String candidate = event.fixed();
                    if (!isConcreteVersion(candidate)) {
                        continue;
                    }
                    String trimmed = candidate.trim();
                    ComparableVersion comparable = new ComparableVersion(trimmed);
                    if (comparable.compareTo(current) <= 0) {
                        continue;
                    }
                    if (isPreRelease(trimmed)) {
                        sawHigherPreRelease = true;
                        continue;
                    }
                    higherStable.add(trimmed);
                }
            }
        }

        if (higherStable.isEmpty()) {
            return new CandidateResult(null, sawHigherPreRelease);
        }

        List<String> candidatePool = higherStable;
        String currentFlavour = extractFlavour(currentVersion);
        if (currentFlavour != null) {
            List<String> sameFlavour = higherStable.stream()
                    .filter(v -> currentFlavour.equals(extractFlavour(v)))
                    .toList();
            if (!sameFlavour.isEmpty()) {
                candidatePool = sameFlavour;
            }
        }

        if (currentMajor != null) {
            Optional<String> sameMajor = candidatePool.stream()
                    .filter(v -> currentMajor.equals(extractMajor(v)))
                    .min(Comparator.comparing(ComparableVersion::new));
            if (sameMajor.isPresent()) {
                return new CandidateResult(sameMajor.get(), false);
            }
        }

        String lowestOverall = candidatePool.stream()
                .min(Comparator.comparing(ComparableVersion::new))
                .orElse(null);
        return new CandidateResult(lowestOverall, false);
    }

    private static boolean matchesMavenPackage(
            OsvAffectedPackage pkg,
            String groupId,
            String artifactId,
            String versionedPurl,
            String unversionedPurl) {
        if (pkg == null) {
            return false;
        }
        String purl = pkg.purl();
        if (purl != null && !purl.isBlank()) {
            if (pkg.ecosystem() != null && !"Maven".equalsIgnoreCase(pkg.ecosystem())) {
                return false;
            }
            return versionedPurl.equals(purl) || unversionedPurl.equals(purl);
        }
        return "Maven".equals(pkg.ecosystem())
                && (groupId + ":" + artifactId).equals(pkg.name());
    }

    public static boolean isPreRelease(String version) {
        return version != null && PRE_RELEASE_PATTERN.matcher(version.trim()).find();
    }

    private static String extractMajor(String version) {
        Matcher matcher = MAJOR_VERSION_PATTERN.matcher(version.trim());
        return matcher.matches() ? matcher.group(1) : null;
    }

    static String extractFlavour(String version) {
        if (version == null || version.isBlank()) {
            return null;
        }
        Matcher matcher = FLAVOUR_SUFFIX_PATTERN.matcher(version.trim());
        return matcher.matches() ? matcher.group(1).toLowerCase(Locale.ROOT) : null;
    }

    public static boolean isConcreteVersion(String version) {
        if (version == null || version.isBlank()) {
            return false;
        }
        if (version.contains("${")
                || version.indexOf('[') >= 0
                || version.indexOf(']') >= 0
                || version.indexOf('(') >= 0
                || version.indexOf(')') >= 0
                || version.indexOf(',') >= 0
                || version.contains("..")
                || version.contains("/")
                || version.contains("\\")) {
            return false;
        }
        return !WHITESPACE_PATTERN.matcher(version).matches();
    }

    public record FixSelection(String fixedVersion, String fixNote) {
    }

    private record CandidateResult(String fixedVersion, boolean preReleaseOnly) {
    }
}
