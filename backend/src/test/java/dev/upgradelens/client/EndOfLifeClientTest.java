package dev.upgradelens.client;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withResourceNotFound;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withServerError;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.upgradelens.config.EndOfLifeProperties;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.ExpectedCount;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;

class EndOfLifeClientTest {

    private static final String BASE_URL = "https://endoflife.date/api/v1";
    private static final Instant FIXED_TIME = Instant.parse("2026-12-26T00:00:00Z");

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    void matchesKnownSpringBootCycleWithDateEolAndSelectsLongestRunwayGaTarget() throws IOException {
        Fixture fixture = createClient(new EndOfLifeProperties(
                BASE_URL, Duration.ofHours(6), Duration.ofSeconds(4), Duration.ofSeconds(4), "eclipse-temurin", "spring-boot"));
        fixture.server.expect(ExpectedCount.once(), requestTo(BASE_URL + "/products/spring-boot"))
                .andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess(loadFixture("spring-boot-v1.json"), MediaType.APPLICATION_JSON));

        EolLookupResult result = fixture.client.lookup(EolProduct.SPRING_BOOT, "2.7.14");

        assertThat(result.status()).isEqualTo(EolLookupStatus.FOUND);
        assertThat(result.product()).isEqualTo(EolProduct.SPRING_BOOT);
        assertThat(result.matchedCycle()).isEqualTo("2.7");
        assertThat(result.latestVersion()).isEqualTo("2.7.18");
        assertThat(result.isEol()).isTrue();
        assertThat(result.eolDate()).isEqualTo(LocalDate.of(2023, 6, 30));
        assertThat(result.isLts()).isFalse();
        // 4.3 is RC1 pre-release, 4.1 has eol=false (no scheduled date), so 4.2 (2027-12-31) wins.
        assertThat(result.latestSupportedTarget()).isEqualTo("4.2.1");
        assertThat(result.warning()).isNull();
        fixture.server.verify();
    }

    @Test
    void handlesEolFalseAndBooleanSupportAndLtsFieldsSafely() throws IOException {
        Fixture fixture = createClient(EndOfLifeProperties.defaults());
        fixture.server.expect(ExpectedCount.once(), requestTo(BASE_URL + "/products/spring-boot"))
                .andRespond(withSuccess(loadFixture("spring-boot-v1.json"), MediaType.APPLICATION_JSON));

        EolLookupResult result = fixture.client.lookup(EolProduct.SPRING_BOOT, "4.1.2");

        assertThat(result.status()).isEqualTo(EolLookupStatus.FOUND);
        assertThat(result.matchedCycle()).isEqualTo("4.1");
        assertThat(result.isEol()).isFalse();
        assertThat(result.eolDate()).isNull();
        assertThat(result.isLts()).isFalse();
        assertThat(result.latestVersion()).isEqualTo("4.1.4");
        fixture.server.verify();
    }

    @Test
    void normalizesNumericCycleAndMatchesJavaMajorVersionsViaEclipseTemurin() throws IOException {
        Fixture fixture = createClient(EndOfLifeProperties.defaults());
        fixture.server.expect(ExpectedCount.once(), requestTo(BASE_URL + "/products/eclipse-temurin"))
                .andRespond(withSuccess(loadFixture("java-v1-traps.json"), MediaType.APPLICATION_JSON));

        EolLookupResult java8 = fixture.client.lookup(EolProduct.JAVA, "1.8");
        EolLookupResult java11 = fixture.client.lookup(EolProduct.JAVA, "11");
        EolLookupResult java17 = fixture.client.lookup(EolProduct.JAVA, "17");
        EolLookupResult java17Patch = fixture.client.lookup(EolProduct.JAVA, "17.0.14");
        EolLookupResult java21 = fixture.client.lookup(EolProduct.JAVA, "21.0.5+1");

        // Subsequent lookups reuse the in-memory cache (server expects ExpectedCount.once()).
        assertThat(EolProduct.JAVA.id()).isEqualTo("eclipse-temurin");

        assertThat(java8.status()).isEqualTo(EolLookupStatus.FOUND);
        assertThat(java8.matchedCycle()).isEqualTo("8");
        assertThat(java8.isEol()).isTrue();
        assertThat(java8.eolDate()).isEqualTo(LocalDate.of(2026, 11, 30));

        assertThat(java11.status()).isEqualTo(EolLookupStatus.FOUND);
        assertThat(java11.matchedCycle()).isEqualTo("11");
        assertThat(java11.isEol()).isTrue();
        assertThat(java11.eolDate()).isEqualTo(LocalDate.of(2023, 9, 30));

        assertThat(java17.status()).isEqualTo(EolLookupStatus.FOUND);
        assertThat(java17.matchedCycle()).isEqualTo("17");
        assertThat(java17.isEol()).isFalse();
        assertThat(java17.eolDate()).isEqualTo(LocalDate.of(2029, 1, 31));
        assertThat(java17.isLts()).isTrue();
        assertThat(java17.latestSupportedTarget()).isEqualTo("25.0.5");

        assertThat(java17Patch.status()).isEqualTo(EolLookupStatus.FOUND);
        assertThat(java17Patch.matchedCycle()).isEqualTo("17");

        assertThat(java21.status()).isEqualTo(EolLookupStatus.FOUND);
        assertThat(java21.matchedCycle()).isEqualTo("21");
        assertThat(java21.isEol()).isFalse();
        assertThat(java21.eolDate()).isNull();
        assertThat(java21.isLts()).isTrue();
        assertThat(java21.latestVersion()).isEqualTo("21.0.5");
        fixture.server.verify();
    }

    @Test
    void returnsUnknownCycleWithoutInventingDates() throws IOException {
        Fixture fixture = createClient(EndOfLifeProperties.defaults());
        fixture.server.expect(ExpectedCount.once(), requestTo(BASE_URL + "/products/spring-boot"))
                .andRespond(withSuccess(loadFixture("spring-boot-v1.json"), MediaType.APPLICATION_JSON));

        EolLookupResult result = fixture.client.lookup(EolProduct.SPRING_BOOT, "99.0.0");

        assertThat(result.status()).isEqualTo(EolLookupStatus.UNKNOWN_CYCLE);
        assertThat(result.matchedCycle()).isNull();
        assertThat(result.isEol()).isNull();
        assertThat(result.eolDate()).isNull();
        assertThat(result.latestSupportedTarget()).isEqualTo("4.2.1");
        assertThat(result.warning()).contains("No matching endoflife.date cycle");
        fixture.server.verify();
    }

    @Test
    void returnsUnavailableOn404HtmlBody() {
        Fixture fixture = createClient(EndOfLifeProperties.defaults());
        fixture.server.expect(ExpectedCount.once(), requestTo(BASE_URL + "/products/eclipse-temurin"))
                .andRespond(withResourceNotFound()
                        .contentType(MediaType.TEXT_HTML)
                        .body("<html><title>Page not Found | endoflife.date</title></html>"));

        EolLookupResult result = fixture.client.lookup(EolProduct.JAVA, "11");

        assertThat(result.status()).isEqualTo(EolLookupStatus.UNAVAILABLE);
        assertThat(result.isEol()).isNull();
        assertThat(result.eolDate()).isNull();
        assertThat(result.warning()).contains("HTTP 404");
        fixture.server.verify();
    }

    @Test
    void returnsUnavailableOnServerErrorTimeoutAndMalformedJson() {
        Fixture serverErr = createClient(EndOfLifeProperties.defaults());
        serverErr.server.expect(requestTo(BASE_URL + "/products/spring-boot"))
                .andRespond(withServerError());
        assertThat(serverErr.client.lookup(EolProduct.SPRING_BOOT, "2.7.14").status())
                .isEqualTo(EolLookupStatus.UNAVAILABLE);
        serverErr.server.verify();

        Fixture timeout = createClient(EndOfLifeProperties.defaults());
        timeout.server.expect(requestTo(BASE_URL + "/products/spring-boot"))
                .andRespond(request -> {
                    throw new ResourceAccessException("Read timed out");
                });
        EolLookupResult timeoutResult = timeout.client.lookup(EolProduct.SPRING_BOOT, "2.7.14");
        assertThat(timeoutResult.status()).isEqualTo(EolLookupStatus.UNAVAILABLE);
        assertThat(timeoutResult.warning()).contains("unreachable or timed out");
        timeout.server.verify();

        Fixture badJson = createClient(EndOfLifeProperties.defaults());
        badJson.server.expect(requestTo(BASE_URL + "/products/spring-boot"))
                .andRespond(withSuccess("{not valid json", MediaType.APPLICATION_JSON));
        EolLookupResult badJsonResult = badJson.client.lookup(EolProduct.SPRING_BOOT, "2.7.14");
        assertThat(badJsonResult.status()).isEqualTo(EolLookupStatus.UNAVAILABLE);
        assertThat(badJsonResult.warning()).contains("invalid data");
        badJson.server.verify();
    }

    @Test
    void cachesResponsesForConfiguredTtlAndRefreshesAfterExpiry() throws IOException {
        Fixture fixture = createClient(EndOfLifeProperties.defaults());
        String body = loadFixture("spring-boot-v1.json");
        fixture.server.expect(ExpectedCount.twice(), requestTo(BASE_URL + "/products/spring-boot"))
                .andRespond(withSuccess(body, MediaType.APPLICATION_JSON));

        // First call populates cache; second call within 6h hits cache.
        fixture.client.lookup(EolProduct.SPRING_BOOT, "2.7.14");
        fixture.clock.advance(Duration.ofHours(5).plusMinutes(59));
        fixture.client.lookup(EolProduct.SPRING_BOOT, "3.5.1");

        // After 6h TTL expires, the next call fetches again.
        fixture.clock.advance(Duration.ofMinutes(2));
        fixture.client.lookup(EolProduct.SPRING_BOOT, "2.7.14");
        fixture.server.verify();
    }

    @Test
    void parsesDateOrBooleanSafelyAndIgnoresUnknownFields() throws IOException {
        EndOfLifeResponseParser parser = new EndOfLifeResponseParser(objectMapper);
        List<EolRelease> releases = parser.parseProductReleases(loadFixture("java-v1-traps.json"));

        assertThat(releases).hasSize(5);
        assertThat(DateOrBoolean.parse("2029-01-31").isDate()).isTrue();
        assertThat(DateOrBoolean.parse("false").isBoolean()).isTrue();
        assertThat(DateOrBoolean.parse("false").flag()).isFalse();
        assertThat(DateOrBoolean.parse("not-a-date").isUnknown()).isTrue();

        Optional<EolRelease> release21 = releases.stream().filter(r -> "21".equals(r.cycle())).findFirst();
        assertThat(release21).isPresent();
        assertThat(release21.get().eol().isBoolean()).isTrue();
        assertThat(release21.get().eol().flag()).isFalse();
        assertThat(release21.get().support().flag()).isFalse();
        assertThat(release21.get().lts().date()).isEqualTo(LocalDate.of(2023, 9, 19));
    }

    @Test
    void doesNotCacheUnavailableResponses() throws IOException {
        Fixture fixture = createClient(EndOfLifeProperties.defaults());
        fixture.server.expect(ExpectedCount.once(), requestTo(BASE_URL + "/products/spring-boot"))
                .andRespond(withServerError());
        fixture.server.expect(ExpectedCount.once(), requestTo(BASE_URL + "/products/spring-boot"))
                .andRespond(withSuccess(loadFixture("spring-boot-v1.json"), MediaType.APPLICATION_JSON));

        assertThat(fixture.client.lookup(EolProduct.SPRING_BOOT, "2.7.14").status())
                .isEqualTo(EolLookupStatus.UNAVAILABLE);
        assertThat(fixture.client.lookup(EolProduct.SPRING_BOOT, "2.7.14").status())
                .isEqualTo(EolLookupStatus.FOUND);
        fixture.server.verify();
    }

    private Fixture createClient(EndOfLifeProperties properties) {
        RestClient.Builder builder = RestClient.builder().baseUrl(properties.baseUrl());
        MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
        MutableClock clock = new MutableClock(FIXED_TIME);
        EndOfLifeClient client = new EndOfLifeClient(properties, builder.build(), objectMapper, clock);
        return new Fixture(client, server, clock);
    }

    private static String loadFixture(String filename) throws IOException {
        String resourcePath = "fixtures/endoflife/" + filename;
        try (InputStream is = EndOfLifeClientTest.class.getClassLoader().getResourceAsStream(resourcePath)) {
            if (is == null) {
                throw new IOException("Fixture not found on classpath: " + resourcePath);
            }
            return new String(is.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private record Fixture(EndOfLifeClient client, MockRestServiceServer server, MutableClock clock) {
    }

    private static final class MutableClock extends Clock {
        private Instant current;

        private MutableClock(Instant initial) {
            this.current = initial;
        }

        private void advance(Duration duration) {
            this.current = this.current.plus(duration);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return current;
        }
    }
}
