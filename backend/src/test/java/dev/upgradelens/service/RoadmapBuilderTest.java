package dev.upgradelens.service;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.LocalDate;
import java.util.List;

import dev.upgradelens.model.DependencyFinding;
import dev.upgradelens.model.RiskLevel;
import dev.upgradelens.model.RoadmapPhase;
import dev.upgradelens.model.RoadmapPriority;
import dev.upgradelens.model.RoadmapStep;
import dev.upgradelens.model.RuntimeComponent;
import dev.upgradelens.model.VersionSource;
import org.junit.jupiter.api.Test;

class RoadmapBuilderTest {

    private final RoadmapBuilder builder = new RoadmapBuilder();

    @Test
    void stagesBoot27Through3xTo4xWithJavaFirstAndMax3Steps() {
        RuntimeComponent java11 = new RuntimeComponent(
                "eclipse-temurin", "11", "21", true, LocalDate.of(2026, 9, 30), "endoflife.date", RiskLevel.RED, null);
        RuntimeComponent boot27 = new RuntimeComponent(
                "spring-boot", "2.7.14", "4.1.2", true, LocalDate.of(2023, 6, 30), "endoflife.date", RiskLevel.RED, null);
        DependencyFinding redDep = redDependency("org.apache.logging.log4j", "log4j-core", "2.14.1", "2.17.1");

        List<RoadmapStep> steps = builder.build(java11, boot27, List.of(redDep));

        assertThat(steps).hasSize(3);
        assertThat(steps.get(0).order()).isEqualTo(1);
        assertThat(steps.get(0).phase()).isEqualTo(RoadmapPhase.RUNTIME);
        assertThat(steps.get(0).fromVersion()).isEqualTo("11");
        assertThat(steps.get(0).toVersion()).isEqualTo("21");
        assertThat(steps.get(0).isIntermediateStep()).isFalse();

        assertThat(steps.get(1).order()).isEqualTo(2);
        assertThat(steps.get(1).phase()).isEqualTo(RoadmapPhase.FRAMEWORK);
        assertThat(steps.get(1).title()).contains("major upgrade");
        assertThat(steps.get(1).fromVersion()).isEqualTo("2.7.14");
        assertThat(steps.get(1).toVersion()).isEqualTo("3.x");
        assertThat(steps.get(1).isIntermediateStep()).isTrue();
        assertThat(steps.get(1).warnings()).anySatisfy(w -> assertThat(w).contains("jakarta.*"));
        assertThat(steps.get(1).warnings()).anySatisfy(w -> assertThat(w).contains("lambda DSL"));

        assertThat(steps.get(2).order()).isEqualTo(3);
        assertThat(steps.get(2).phase()).isEqualTo(RoadmapPhase.FRAMEWORK);
        assertThat(steps.get(2).title()).contains("major upgrade");
        assertThat(steps.get(2).fromVersion()).isEqualTo("3.x");
        assertThat(steps.get(2).toVersion()).isEqualTo("4.1.2");
        assertThat(steps.get(2).isIntermediateStep()).isFalse();
        assertThat(steps.get(2).warnings()).anySatisfy(w -> assertThat(w).contains("Spring Framework 7 / Jakarta EE 11"));
    }

    @Test
    void addsDependencyStepWhenFewerThanThreeStepsUsed() {
        RuntimeComponent java21 = new RuntimeComponent(
                "eclipse-temurin", "21", "25", false, LocalDate.of(2031, 9, 30), "endoflife.date", RiskLevel.GREEN, null);
        RuntimeComponent boot32 = new RuntimeComponent(
                "spring-boot", "3.2.5", "4.1.2", true, LocalDate.of(2024, 12, 31), "endoflife.date", RiskLevel.RED, null);
        DependencyFinding orangeDep = new DependencyFinding(
                "com.fasterxml.jackson.core", "jackson-databind", "2.13.3", true, VersionSource.EXPLICIT,
                "compile", false, RiskLevel.ORANGE, List.of("HIGH CVE"), "2.13.4.2", null, List.of(), null, false);

        List<RoadmapStep> steps = builder.build(java21, boot32, List.of(orangeDep));

        assertThat(steps).hasSize(2);
        assertThat(steps.get(0).phase()).isEqualTo(RoadmapPhase.FRAMEWORK);
        assertThat(steps.get(0).title()).contains("major upgrade");
        assertThat(steps.get(0).fromVersion()).isEqualTo("3.2.5");
        assertThat(steps.get(0).toVersion()).isEqualTo("4.1.2");
        assertThat(steps.get(0).isIntermediateStep()).isFalse();

        assertThat(steps.get(1).phase()).isEqualTo(RoadmapPhase.DEPENDENCY);
        assertThat(steps.get(1).priority()).isEqualTo(RoadmapPriority.MEDIUM);
        assertThat(steps.get(1).warnings()).anySatisfy(w -> assertThat(w).contains("jackson-databind"));
    }

    @Test
    void doesNotInventTargetsWhenEolDataIsUnavailable() {
        RuntimeComponent java11 = new RuntimeComponent(
                "eclipse-temurin", "11", null, null, null, "endoflife.date", RiskLevel.UNKNOWN, "404");
        RuntimeComponent boot27 = new RuntimeComponent(
                "spring-boot", "2.7.14", null, null, null, "endoflife.date", RiskLevel.UNKNOWN, "unavailable");
        DependencyFinding redDep = redDependency("org.example", "vuln", "1.0.0", "1.1.0");

        List<RoadmapStep> steps = builder.build(java11, boot27, List.of(redDep));

        assertThat(steps).hasSize(1);
        assertThat(steps.get(0).phase()).isEqualTo(RoadmapPhase.DEPENDENCY);
    }

    @Test
    void reservesFinalSlotForGaTargetWhenBoot1xUpgradesTo4xWithJavaStep() {
        RuntimeComponent java8 = new RuntimeComponent(
                "eclipse-temurin", "8", "21", true, LocalDate.of(2025, 3, 31), "endoflife.date", RiskLevel.RED, null);
        RuntimeComponent boot15 = new RuntimeComponent(
                "spring-boot", "1.5.22", "4.1.2", true, LocalDate.of(2019, 8, 6), "endoflife.date", RiskLevel.RED, null);

        List<RoadmapStep> steps = builder.build(java8, boot15, List.of());

        assertThat(steps).hasSize(3);
        assertThat(steps.get(0).phase()).isEqualTo(RoadmapPhase.RUNTIME);
        assertThat(steps.get(0).fromVersion()).isEqualTo("8");
        assertThat(steps.get(0).toVersion()).isEqualTo("21");

        assertThat(steps.get(1).phase()).isEqualTo(RoadmapPhase.FRAMEWORK);
        assertThat(steps.get(1).fromVersion()).isEqualTo("1.5.22");
        assertThat(steps.get(1).toVersion()).isEqualTo("3.x");
        assertThat(steps.get(1).isIntermediateStep()).isTrue();

        assertThat(steps.get(2).phase()).isEqualTo(RoadmapPhase.FRAMEWORK);
        assertThat(steps.get(2).fromVersion()).isEqualTo("3.x");
        assertThat(steps.get(2).toVersion()).isEqualTo("4.1.2");
        assertThat(steps.get(2).isIntermediateStep()).isFalse();
    }

    @Test
    void labelsSpringBootPatchMinorAndMajorUpgradesAccurately() {
        RuntimeComponent java21 = new RuntimeComponent(
                "eclipse-temurin", "21", "25", false, LocalDate.of(2031, 9, 30), "endoflife.date", RiskLevel.GREEN, null);

        // Same major and minor, higher patch -> "patch upgrade"
        RuntimeComponent bootPatch = new RuntimeComponent(
                "spring-boot", "4.1.1", "4.1.4", false, LocalDate.of(2027, 7, 31), "endoflife.date", RiskLevel.GREEN, null);
        List<RoadmapStep> patchSteps = builder.build(java21, bootPatch, List.of());
        assertThat(patchSteps).hasSize(1);
        assertThat(patchSteps.get(0).title()).contains("patch upgrade");
        assertThat(patchSteps.get(0).warnings()).anySatisfy(w -> assertThat(w).contains("patch upgrade"));

        // Same major, higher minor -> "minor upgrade"
        RuntimeComponent bootMinor = new RuntimeComponent(
                "spring-boot", "4.1.1", "4.2.1", false, LocalDate.of(2027, 7, 31), "endoflife.date", RiskLevel.GREEN, null);
        List<RoadmapStep> minorSteps = builder.build(java21, bootMinor, List.of());
        assertThat(minorSteps).hasSize(1);
        assertThat(minorSteps.get(0).title()).contains("minor upgrade");
        assertThat(minorSteps.get(0).warnings()).anySatisfy(w -> assertThat(w).contains("minor upgrade"));

        // Higher major -> "major upgrade"
        RuntimeComponent bootMajor = new RuntimeComponent(
                "spring-boot", "3.5.0", "4.2.1", false, LocalDate.of(2026, 6, 30), "endoflife.date", RiskLevel.ORANGE, null);
        List<RoadmapStep> majorSteps = builder.build(java21, bootMajor, List.of());
        assertThat(majorSteps).hasSize(1);
        assertThat(majorSteps.get(0).title()).contains("major upgrade");
    }

    private static DependencyFinding redDependency(String g, String a, String v, String fix) {
        return new DependencyFinding(
                g, a, v, true, VersionSource.EXPLICIT, "compile", false,
                RiskLevel.RED, List.of("CRITICAL CVE"), fix, null, List.of(), null, false);
    }
}
