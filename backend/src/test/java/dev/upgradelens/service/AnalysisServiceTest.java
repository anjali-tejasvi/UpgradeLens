package dev.upgradelens.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicReference;

import dev.upgradelens.client.EndOfLifeClient;
import dev.upgradelens.client.EolLookupResult;
import dev.upgradelens.client.EolLookupStatus;
import dev.upgradelens.client.EolProduct;
import dev.upgradelens.client.OsvBatchResult;
import dev.upgradelens.client.OsvClient;
import dev.upgradelens.config.OsvProperties;
import dev.upgradelens.model.AnalysisReport;
import dev.upgradelens.model.RiskLevel;
import dev.upgradelens.parser.HardenedXmlParser;
import dev.upgradelens.parser.PomExtractor;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

class AnalysisServiceTest {

    private static final String POM = """
            <project xmlns="http://maven.apache.org/POM/4.0.0">
              <modelVersion>4.0.0</modelVersion>
              <parent>
                <groupId>org.springframework.boot</groupId>
                <artifactId>spring-boot-starter-parent</artifactId>
                <version>2.7.14</version>
              </parent>
              <groupId>com.example</groupId>
              <artifactId>demo</artifactId>
              <version>1.0.0</version>
              <properties>
                <java.version>11</java.version>
              </properties>
              <dependencies>
                <dependency>
                  <groupId>org.apache.commons</groupId>
                  <artifactId>commons-text</artifactId>
                  <version>1.9</version>
                </dependency>
              </dependencies>
            </project>
            """;

    @Test
    void sharesSingleTwelveSecondDeadlineAcrossEolAndOsvPhases() {
        Instant start = Instant.parse("2026-12-26T15:00:00Z");
        AtomicReference<Instant> now = new AtomicReference<>(start);
        Clock advancingClock = new Clock() {
            @Override
            public java.time.ZoneId getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(java.time.ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return now.get();
            }
        };

        EndOfLifeClient eolClient = mock(EndOfLifeClient.class);
        OsvClient osvClient = mock(OsvClient.class);
        OsvProperties osvProperties = OsvProperties.defaults();
        Instant expectedSharedDeadline = start.plus(Duration.ofSeconds(12));

        // Simulate Java EOL lookup consuming 5 seconds of the shared 12-second budget.
        when(eolClient.lookup(EolProduct.JAVA, "11")).thenAnswer(inv -> {
            now.set(now.get().plusSeconds(5));
            return new EolLookupResult(
                    EolProduct.JAVA, "11", EolLookupStatus.FOUND, "11", "11.0.25", "21",
                    true, LocalDate.of(2026, 9, 30), true, null);
        });
        when(eolClient.lookup(EolProduct.SPRING_BOOT, "2.7.14")).thenAnswer(inv -> {
            now.set(now.get().plusSeconds(2));
            return new EolLookupResult(
                    EolProduct.SPRING_BOOT, "2.7.14", EolLookupStatus.FOUND, "2.7", "2.7.18", "4.1.2",
                    true, LocalDate.of(2023, 6, 30), false, null);
        });
        when(osvClient.queryDependencies(anyList(), any(Instant.class)))
                .thenReturn(new OsvBatchResult(java.util.List.of(), false, java.util.List.of()));

        AnalysisService service = new AnalysisService(
                new PomExtractor(new HardenedXmlParser()),
                eolClient,
                osvClient,
                new RiskEvaluator(new FixedVersionSelector()),
                new RoadmapBuilder(),
                osvProperties,
                advancingClock);

        service.analyze(POM);

        ArgumentCaptor<Instant> deadlineCaptor = ArgumentCaptor.forClass(Instant.class);
        verify(osvClient).queryDependencies(anyList(), deadlineCaptor.capture());
        assertThat(deadlineCaptor.getValue()).isEqualTo(expectedSharedDeadline);
    }

    @Test
    void skipsOsvWhenEolPhaseConsumesEntireTwelveSecondBudget() {
        Instant start = Instant.parse("2026-12-26T15:00:00Z");
        AtomicReference<Instant> now = new AtomicReference<>(start);
        Clock advancingClock = new Clock() {
            @Override
            public java.time.ZoneId getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(java.time.ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return now.get();
            }
        };

        EndOfLifeClient eolClient = mock(EndOfLifeClient.class);
        OsvClient osvClient = mock(OsvClient.class);

        when(eolClient.lookup(EolProduct.JAVA, "11")).thenAnswer(inv -> {
            now.set(now.get().plusSeconds(12));
            return new EolLookupResult(
                    EolProduct.JAVA, "11", EolLookupStatus.FOUND, "11", "11.0.25", "21",
                    true, LocalDate.of(2026, 9, 30), true, null);
        });

        AnalysisService service = new AnalysisService(
                new PomExtractor(new HardenedXmlParser()),
                eolClient,
                osvClient,
                new RiskEvaluator(new FixedVersionSelector()),
                new RoadmapBuilder(),
                OsvProperties.defaults(),
                advancingClock);

        AnalysisReport report = service.analyze(POM);

        verify(eolClient, never()).lookup(EolProduct.SPRING_BOOT, "2.7.14");
        verify(osvClient, never()).queryDependencies(anyList(), any(Instant.class));
        assertThat(report.partialData()).isTrue();
        assertThat(report.warnings()).anySatisfy(w -> assertThat(w).contains("12s analysis deadline exceeded"));
        assertThat(report.dependencies().get(0).risk()).isEqualTo(RiskLevel.UNKNOWN);
    }
}
