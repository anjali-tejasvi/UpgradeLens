package dev.upgradelens.service;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import dev.upgradelens.model.DependencyFinding;
import dev.upgradelens.model.RiskLevel;
import dev.upgradelens.model.RoadmapPhase;
import dev.upgradelens.model.RoadmapPriority;
import dev.upgradelens.model.RoadmapStep;
import dev.upgradelens.model.RuntimeComponent;
import org.apache.maven.artifact.versioning.ComparableVersion;
import org.springframework.stereotype.Component;

/**
 * Builds a staged upgrade roadmap of at most 3 steps per SPEC.md section 6.
 * Never recommends a direct cross-major Spring Boot jump and never targets an EOL version.
 */
@Component
public class RoadmapBuilder {

    static final int MAX_STEPS = 3;
    private static final int MAX_DEPENDENCY_WARNINGS = 5;
    private static final Pattern JAVA_MAJOR_PATTERN = Pattern.compile("^(?:1\\.)?(\\d+)(?:[._+-].*)?$");
    private static final Pattern BOOT_MAJOR_PATTERN = Pattern.compile("^(\\d+)(?:[._+-].*)?$");

    public List<RoadmapStep> build(
            RuntimeComponent javaRuntime,
            RuntimeComponent springBootRuntime,
            List<DependencyFinding> dependencies) {
        List<RoadmapStep> steps = new ArrayList<>();

        Integer currentBootMajor = parseMajor(BOOT_MAJOR_PATTERN, springBootRuntime != null ? springBootRuntime.currentVersion() : null);
        String bootTarget = springBootRuntime != null ? springBootRuntime.latestVersion() : null;
        Integer targetBootMajor = parseMajor(BOOT_MAJOR_PATTERN, bootTarget);

        Integer currentJavaMajor = parseMajor(JAVA_MAJOR_PATTERN, javaRuntime != null ? javaRuntime.currentVersion() : null);
        String javaTarget = javaRuntime != null ? javaRuntime.latestVersion() : null;
        Integer targetJavaMajor = parseMajor(JAVA_MAJOR_PATTERN, javaTarget);

        // 1. Java runtime step first if required by the Boot target or if Java itself is RED/ORANGE.
        if (currentJavaMajor != null && shouldUpgradeJava(javaRuntime, currentJavaMajor, targetJavaMajor, targetBootMajor)) {
            String resolvedJavaTarget = resolveJavaTarget(currentJavaMajor, javaTarget, targetJavaMajor, targetBootMajor);
            if (resolvedJavaTarget != null) {
                RoadmapPriority priority = (javaRuntime.risk() == RiskLevel.RED
                        || (targetBootMajor != null && targetBootMajor >= 3 && currentJavaMajor < 17))
                        ? RoadmapPriority.HIGH
                        : RoadmapPriority.MEDIUM;
                steps.add(new RoadmapStep(
                        steps.size() + 1,
                        RoadmapPhase.RUNTIME,
                        "Upgrade Java " + javaRuntime.currentVersion() + " -> " + resolvedJavaTarget,
                        javaRuntime.currentVersion(),
                        resolvedJavaTarget,
                        priority,
                        false,
                        javaWarnings(currentJavaMajor)));
            }
        }

        // 2. Staged Spring Boot framework steps (never a direct jump across majors).
        if (currentBootMajor != null && targetBootMajor != null && bootTarget != null) {
            String bootFrom = springBootRuntime.currentVersion();
            RoadmapPriority bootPriority = (springBootRuntime.risk() == RiskLevel.RED
                    || springBootRuntime.risk() == RiskLevel.ORANGE)
                    ? RoadmapPriority.HIGH
                    : RoadmapPriority.MEDIUM;

            if (targetBootMajor > currentBootMajor) {
                int remainingSlots = MAX_STEPS - steps.size();
                if (remainingSlots <= 0) {
                    return List.copyOf(steps);
                }

                if (targetBootMajor - currentBootMajor == 1) {
                    steps.add(new RoadmapStep(
                            steps.size() + 1,
                            RoadmapPhase.FRAMEWORK,
                            "Spring Boot " + bootFrom + " -> " + bootTarget + " (major upgrade to supported GA target)",
                            bootFrom,
                            bootTarget,
                            bootPriority,
                            false,
                            bootMajorWarnings(targetBootMajor)));
                } else if (remainingSlots >= 2) {
                    int intermediateSlots = remainingSlots - 1;
                    int finalIntermediateMajor = targetBootMajor - 1;
                    int neededIntermediate = finalIntermediateMajor - currentBootMajor;

                    int stageNumber = 1;
                    String rollingFrom = bootFrom;

                    if (neededIntermediate <= intermediateSlots) {
                        for (int nextMajor = currentBootMajor + 1; nextMajor <= finalIntermediateMajor; nextMajor++) {
                            String intermediateVersion = nextMajor + ".x";
                            steps.add(new RoadmapStep(
                                    steps.size() + 1,
                                    RoadmapPhase.FRAMEWORK,
                                    "Stage " + stageNumber + ": Spring Boot " + rollingFrom + " -> " + intermediateVersion
                                            + " (intermediate major upgrade)",
                                    rollingFrom,
                                    intermediateVersion,
                                    bootPriority,
                                    true,
                                    bootMajorWarnings(nextMajor)));
                            rollingFrom = intermediateVersion;
                            stageNumber++;
                        }
                    } else {
                        // Reserve the last slot for the final GA target when step budget is constrained.
                        String intermediateVersion = finalIntermediateMajor + ".x";
                        steps.add(new RoadmapStep(
                                steps.size() + 1,
                                RoadmapPhase.FRAMEWORK,
                                "Stage " + stageNumber + ": Spring Boot " + rollingFrom + " -> " + intermediateVersion
                                        + " (intermediate major upgrade)",
                                rollingFrom,
                                intermediateVersion,
                                bootPriority,
                                true,
                                bootMajorWarnings(finalIntermediateMajor)));
                        rollingFrom = intermediateVersion;
                        stageNumber++;
                    }

                    steps.add(new RoadmapStep(
                            steps.size() + 1,
                            RoadmapPhase.FRAMEWORK,
                            "Stage " + stageNumber + ": Spring Boot " + rollingFrom + " -> " + bootTarget
                                    + " (major upgrade to supported GA target)",
                            rollingFrom,
                            bootTarget,
                            bootPriority,
                            false,
                            bootMajorWarnings(targetBootMajor)));
                }
            } else if (targetBootMajor.equals(currentBootMajor)
                    && new ComparableVersion(bootFrom).compareTo(new ComparableVersion(bootTarget)) < 0
                    && steps.size() < MAX_STEPS) {
                String upgradeType = classifyBootUpgrade(bootFrom, bootTarget);
                steps.add(new RoadmapStep(
                        steps.size() + 1,
                        RoadmapPhase.FRAMEWORK,
                        "Upgrade Spring Boot " + bootFrom + " -> " + bootTarget + " (" + upgradeType + ")",
                        bootFrom,
                        bootTarget,
                        bootPriority,
                        false,
                        List.of("Verify release notes and test suite compatibility for " + upgradeType + ".")));
            }
        }

        // 3. Optional DEPENDENCY step summarizing RED/ORANGE upgrades only if fewer than 3 steps are used.
        if (steps.size() < MAX_STEPS && dependencies != null) {
            List<DependencyFinding> urgent = dependencies.stream()
                    .filter(d -> d.risk() == RiskLevel.RED || d.risk() == RiskLevel.ORANGE)
                    .toList();
            if (!urgent.isEmpty()) {
                long redCount = urgent.stream().filter(d -> d.risk() == RiskLevel.RED).count();
                long orangeCount = urgent.stream().filter(d -> d.risk() == RiskLevel.ORANGE).count();
                List<String> depWarnings = new ArrayList<>();
                for (int i = 0; i < Math.min(urgent.size(), MAX_DEPENDENCY_WARNINGS); i++) {
                    DependencyFinding d = urgent.get(i);
                    String targetNote = d.fixedVersion() != null
                            ? "-> " + d.fixedVersion()
                            : (d.fixNote() != null ? "(" + d.fixNote() + ")" : "(review advisory)");
                    depWarnings.add(d.groupId() + ":" + d.artifactId() + " " + d.version() + " " + targetNote);
                }
                if (urgent.size() > MAX_DEPENDENCY_WARNINGS) {
                    depWarnings.add("...and " + (urgent.size() - MAX_DEPENDENCY_WARNINGS) + " more RED/ORANGE dependencies.");
                }
                steps.add(new RoadmapStep(
                        steps.size() + 1,
                        RoadmapPhase.DEPENDENCY,
                        "Upgrade vulnerable dependencies (" + redCount + " RED, " + orangeCount + " ORANGE)",
                        null,
                        null,
                        redCount > 0 ? RoadmapPriority.HIGH : RoadmapPriority.MEDIUM,
                        false,
                        depWarnings));
            }
        }

        return List.copyOf(steps);
    }

    private static boolean shouldUpgradeJava(
            RuntimeComponent javaRuntime,
            int currentJavaMajor,
            Integer targetJavaMajor,
            Integer targetBootMajor) {
        if (targetBootMajor != null && targetBootMajor >= 3 && currentJavaMajor < 17) {
            return true;
        }
        if (javaRuntime != null
                && (javaRuntime.risk() == RiskLevel.RED || javaRuntime.risk() == RiskLevel.ORANGE)
                && targetJavaMajor != null
                && targetJavaMajor > currentJavaMajor) {
            return true;
        }
        return false;
    }

    private static String resolveJavaTarget(
            int currentJavaMajor,
            String javaTarget,
            Integer targetJavaMajor,
            Integer targetBootMajor) {
        if (javaTarget != null && targetJavaMajor != null && targetJavaMajor > currentJavaMajor) {
            if (targetBootMajor == null || targetBootMajor < 3 || targetJavaMajor >= 17) {
                return javaTarget;
            }
        }
        if (targetBootMajor != null && targetBootMajor >= 3 && currentJavaMajor < 17) {
            return "17+";
        }
        return null;
    }

    private static List<String> javaWarnings(int currentJavaMajor) {
        List<String> warnings = new ArrayList<>();
        if (currentJavaMajor <= 11) {
            warnings.add("Removed JDK modules (JAXB, Activation) require explicit dependencies.");
        }
        warnings.add("Strong encapsulation blocks illegal reflective access (--add-opens).");
        return warnings;
    }

    private static List<String> bootMajorWarnings(int targetMajor) {
        if (targetMajor == 3) {
            return List.of(
                    "Migrate javax.* imports to jakarta.* across code and dependencies.",
                    "Replace WebSecurityConfigurerAdapter with SecurityFilterChain beans and lambda DSL.");
        }
        if (targetMajor >= 4) {
            return List.of(
                    "Align with Spring Framework 7 / Jakarta EE 11 and remove deprecated 3.x properties/starters.");
        }
        return List.of();
    }

    static String classifyBootUpgrade(String fromVersion, String toVersion) {
        VersionParts from = parseVersionParts(fromVersion);
        VersionParts to = parseVersionParts(toVersion);
        if (from != null && to != null) {
            if (to.major() > from.major()) {
                return "major upgrade";
            }
            if (to.major() == from.major() && to.minor() > from.minor()) {
                return "minor upgrade";
            }
            if (to.major() == from.major() && to.minor() == from.minor() && to.patch() > from.patch()) {
                return "patch upgrade";
            }
        }
        return "patch upgrade";
    }

    private static VersionParts parseVersionParts(String version) {
        if (version == null || version.isBlank()) {
            return null;
        }
        Matcher matcher = Pattern.compile("^(\\d+)(?:\\.(\\d+))?(?:\\.(\\d+))?(?:[._+-].*)?$")
                .matcher(version.trim());
        if (!matcher.matches()) {
            return null;
        }
        try {
            int major = Integer.parseInt(matcher.group(1));
            int minor = matcher.group(2) != null ? Integer.parseInt(matcher.group(2)) : 0;
            int patch = matcher.group(3) != null ? Integer.parseInt(matcher.group(3)) : 0;
            return new VersionParts(major, minor, patch);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static Integer parseMajor(Pattern pattern, String version) {
        if (version == null || version.isBlank()) {
            return null;
        }
        Matcher matcher = pattern.matcher(version.trim());
        if (!matcher.matches()) {
            return null;
        }
        try {
            return Integer.parseInt(matcher.group(1));
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private record VersionParts(int major, int minor, int patch) {
    }
}
