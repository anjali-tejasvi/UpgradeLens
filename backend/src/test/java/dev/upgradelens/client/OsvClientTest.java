package dev.upgradelens.client;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.content;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.jsonPath;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withServerError;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.Executors;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.upgradelens.config.OsvProperties;
import dev.upgradelens.model.Severity;
import dev.upgradelens.model.VersionSource;
import dev.upgradelens.parser.ParsedDependency;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.ExpectedCount;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;

class OsvClientTest {

    private static final String BASE_URL = "https://api.osv.dev/v1";
    private static final Instant FIXED_TIME = Instant.parse("2026-12-26T15:00:00Z");

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    void queriesBatchAndFetchesUniqueVulnerabilityDetails() {
        Fixture fixture = createClient(singleThreadedDefaults());
        ParsedDependency jackson = dep("com.fasterxml.jackson.core", "jackson-databind", "2.13.3");

        fixture.batchServer.expect(ExpectedCount.once(), requestTo(BASE_URL + "/querybatch"))
                .andExpect(method(HttpMethod.POST))
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                .andExpect(jsonPath("$.queries.length()").value(1))
                .andExpect(jsonPath("$.queries[0].package.ecosystem").value("Maven"))
                .andExpect(jsonPath("$.queries[0].package.name").value("com.fasterxml.jackson.core:jackson-databind"))
                .andExpect(jsonPath("$.queries[0].version").value("2.13.3"))
                .andRespond(withSuccess("""
                        {
                          "results": [
                            { "vulns": [ { "id": "GHSA-jjjh-jjxp-wpff" } ] }
                          ]
                        }
                        """, MediaType.APPLICATION_JSON));

        fixture.detailServer.expect(ExpectedCount.once(), requestTo(BASE_URL + "/vulns/GHSA-jjjh-jjxp-wpff"))
                .andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess("""
                        {
                          "id": "GHSA-jjjh-jjxp-wpff",
                          "aliases": ["CVE-2022-42003"],
                          "summary": "Deep wrapper array nesting causes DoS",
                          "severity": [
                            { "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H" }
                          ],
                          "database_specific": {
                            "severity": "HIGH"
                          },
                          "affected": [
                            {
                              "package": {
                                "ecosystem": "Maven",
                                "name": "com.fasterxml.jackson.core:jackson-databind",
                                "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-databind"
                              },
                              "ranges": [
                                {
                                  "type": "ECOSYSTEM",
                                  "events": [
                                    { "introduced": "2.13.0" },
                                    { "fixed": "2.13.4.2" }
                                  ]
                                }
                              ]
                            }
                          ],
                          "references": [
                            { "type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2022-42003" }
                          ]
                        }
                        """, MediaType.APPLICATION_JSON));

        OsvBatchResult result = fixture.client.queryDependencies(List.of(jackson));

        assertThat(result.partialData()).isFalse();
        assertThat(result.warnings()).isEmpty();
        assertThat(result.results()).hasSize(1);
        OsvDependencyResult depResult = result.results().get(0);
        assertThat(depResult.status()).isEqualTo(OsvLookupStatus.FOUND);
        assertThat(depResult.partialData()).isFalse();
        assertThat(depResult.vulnerabilities()).hasSize(1);

        OsvVulnerabilityDetail vuln = depResult.vulnerabilities().get(0);
        assertThat(vuln.id()).isEqualTo("GHSA-jjjh-jjxp-wpff");
        assertThat(vuln.aliases()).containsExactly("CVE-2022-42003");
        assertThat(vuln.summary()).isEqualTo("Deep wrapper array nesting causes DoS");
        assertThat(vuln.severity()).isEqualTo(Severity.HIGH);
        // Vector strings are never parsed per SPEC.md.
        assertThat(vuln.cvssScore()).isNull();
        assertThat(vuln.url()).isEqualTo("https://osv.dev/vulnerability/GHSA-jjjh-jjxp-wpff");
        assertThat(vuln.references()).containsExactly(
                new OsvReference("ADVISORY", "https://nvd.nist.gov/vuln/detail/CVE-2022-42003"));
        assertThat(vuln.affected().get(0).ranges().get(0).events())
                .containsExactly(
                        new OsvAffectedRange.OsvRangeEvent("2.13.0", null, null),
                        new OsvAffectedRange.OsvRangeEvent(null, "2.13.4.2", null));

        fixture.batchServer.verify();
        fixture.detailServer.verify();
    }

    @Test
    void distinguishesCleanEmptyResultFromFailure() {
        Fixture fixture = createClient(singleThreadedDefaults());
        ParsedDependency starter = dep("org.springframework.boot", "spring-boot-starter-web", "3.5.0");

        fixture.batchServer.expect(ExpectedCount.once(), requestTo(BASE_URL + "/querybatch"))
                .andRespond(withSuccess("""
                        { "results": [ {} ] }
                        """, MediaType.APPLICATION_JSON));

        OsvBatchResult result = fixture.client.queryDependencies(List.of(starter));

        assertThat(result.partialData()).isFalse();
        assertThat(result.warnings()).isEmpty();
        OsvDependencyResult depResult = result.results().get(0);
        assertThat(depResult.status()).isEqualTo(OsvLookupStatus.NO_VULNERABILITIES);
        assertThat(depResult.vulnerabilities()).isEmpty();
        assertThat(depResult.partialData()).isFalse();
        fixture.batchServer.verify();
        fixture.detailServer.verify();
    }

    @Test
    void mapsSeverityIncludingModerateToMediumAndUnknownNeverLow() {
        assertThat(OsvResponseParser.mapSeverity("CRITICAL")).isEqualTo(Severity.CRITICAL);
        assertThat(OsvResponseParser.mapSeverity("high")).isEqualTo(Severity.HIGH);
        assertThat(OsvResponseParser.mapSeverity("MODERATE")).isEqualTo(Severity.MEDIUM);
        assertThat(OsvResponseParser.mapSeverity("medium")).isEqualTo(Severity.MEDIUM);
        assertThat(OsvResponseParser.mapSeverity("LOW")).isEqualTo(Severity.LOW);
        assertThat(OsvResponseParser.mapSeverity(null)).isEqualTo(Severity.UNKNOWN);
        assertThat(OsvResponseParser.mapSeverity("")).isEqualTo(Severity.UNKNOWN);
        assertThat(OsvResponseParser.mapSeverity("IMPORTANT")).isEqualTo(Severity.UNKNOWN);
    }

    @Test
    void skipsUnresolvedRangesAndInvalidCoordinatesWithoutCallingOsv() {
        Fixture fixture = createClient(singleThreadedDefaults());
        List<ParsedDependency> deps = List.of(
                new ParsedDependency("com.example", "unresolved", null, false, VersionSource.UNRESOLVED, "compile", false),
                new ParsedDependency("com.example", "range-lib", "[1.0,2.0)", true, VersionSource.EXPLICIT, "compile", false),
                new ParsedDependency("com.bad/../evil", "lib", "1.0.0", true, VersionSource.EXPLICIT, "compile", false),
                new ParsedDependency("com.example", "bad name", "1.0.0", true, VersionSource.EXPLICIT, "compile", false),
                new ParsedDependency("a".repeat(257), "too-long", "1.0.0", true, VersionSource.EXPLICIT, "compile", false));

        OsvBatchResult result = fixture.client.queryDependencies(deps);

        assertThat(result.partialData()).isTrue();
        assertThat(result.results()).allSatisfy(r -> {
            assertThat(r.status()).isEqualTo(OsvLookupStatus.SKIPPED);
            assertThat(r.partialData()).isTrue();
            assertThat(r.warnings()).isNotEmpty();
        });
        // Zero HTTP requests expected.
        fixture.batchServer.verify();
        fixture.detailServer.verify();
    }

    @Test
    void deduplicatesVulnerabilityIdsAndRetainsNumericCvssScore() {
        Fixture fixture = createClient(singleThreadedDefaults());
        ParsedDependency depA = dep("com.example", "lib-a", "1.0.0");
        ParsedDependency depB = dep("com.example", "lib-b", "2.0.0");

        fixture.batchServer.expect(ExpectedCount.once(), requestTo(BASE_URL + "/querybatch"))
                .andExpect(jsonPath("$.queries.length()").value(2))
                .andRespond(withSuccess("""
                        {
                          "results": [
                            { "vulns": [ { "id": "GHSA-dup-1" } ] },
                            { "vulns": [ { "id": "GHSA-dup-1" }, { "id": "GHSA-uniq-2" } ] }
                          ]
                        }
                        """, MediaType.APPLICATION_JSON));

        fixture.detailServer.expect(ExpectedCount.once(), requestTo(BASE_URL + "/vulns/GHSA-dup-1"))
                .andRespond(withSuccess("""
                        {
                          "id": "GHSA-dup-1",
                          "summary": "Shared advisory",
                          "database_specific": { "severity": "MODERATE", "cvss_score": 6.5 }
                        }
                        """, MediaType.APPLICATION_JSON));

        fixture.detailServer.expect(ExpectedCount.once(), requestTo(BASE_URL + "/vulns/GHSA-uniq-2"))
                .andRespond(withSuccess("""
                        {
                          "id": "GHSA-uniq-2",
                          "summary": "Second advisory"
                        }
                        """, MediaType.APPLICATION_JSON));

        OsvBatchResult result = fixture.client.queryDependencies(List.of(depA, depB));

        assertThat(result.partialData()).isFalse();
        assertThat(result.results().get(0).vulnerabilities()).hasSize(1);
        assertThat(result.results().get(0).vulnerabilities().get(0).severity()).isEqualTo(Severity.MEDIUM);
        assertThat(result.results().get(0).vulnerabilities().get(0).cvssScore()).isEqualTo(6.5);
        assertThat(result.results().get(1).vulnerabilities()).hasSize(2);
        assertThat(result.results().get(1).vulnerabilities().get(1).severity()).isEqualTo(Severity.UNKNOWN);
        fixture.batchServer.verify();
        fixture.detailServer.verify();
    }

    @Test
    void cachesSuccessfulResultsByCoordinateAndVersionForConfiguredTtl() {
        Fixture fixture = createClient(singleThreadedDefaults());
        ParsedDependency dep = dep("org.apache.commons", "commons-text", "1.10.0");

        fixture.batchServer.expect(ExpectedCount.twice(), requestTo(BASE_URL + "/querybatch"))
                .andRespond(withSuccess("""
                        { "results": [ {} ] }
                        """, MediaType.APPLICATION_JSON));

        // First call populates cache; second within 6h avoids any HTTP call.
        assertThat(fixture.client.queryDependencies(List.of(dep)).results().get(0).status())
                .isEqualTo(OsvLookupStatus.NO_VULNERABILITIES);
        fixture.clock.advance(Duration.ofHours(5).plusMinutes(59));
        assertThat(fixture.client.queryDependencies(List.of(dep)).results().get(0).status())
                .isEqualTo(OsvLookupStatus.NO_VULNERABILITIES);

        // After 6h expires, querybatch is called again.
        fixture.clock.advance(Duration.ofMinutes(2));
        assertThat(fixture.client.queryDependencies(List.of(dep)).results().get(0).status())
                .isEqualTo(OsvLookupStatus.NO_VULNERABILITIES);

        fixture.batchServer.verify();
    }

    @Test
    void maps5xxMalformedAndTimeoutFailuresWithoutCachingThemAsClean() {
        ParsedDependency dep = dep("com.example", "flaky", "1.0.0");

        Fixture serverErr = createClient(singleThreadedDefaults());
        serverErr.batchServer.expect(requestTo(BASE_URL + "/querybatch")).andRespond(withServerError());
        serverErr.batchServer.expect(requestTo(BASE_URL + "/querybatch"))
                .andRespond(withSuccess("""
                        { "results": [ {} ] }
                        """, MediaType.APPLICATION_JSON));
        OsvBatchResult errResult = serverErr.client.queryDependencies(List.of(dep));
        assertThat(errResult.partialData()).isTrue();
        assertThat(errResult.results().get(0).status()).isEqualTo(OsvLookupStatus.UNAVAILABLE);
        assertThat(errResult.warnings()).anyMatch(w -> w.contains("HTTP 500"));
        // Failure must not have been cached: next call hits OSV and succeeds.
        assertThat(serverErr.client.queryDependencies(List.of(dep)).results().get(0).status())
                .isEqualTo(OsvLookupStatus.NO_VULNERABILITIES);
        serverErr.batchServer.verify();

        Fixture malformed = createClient(singleThreadedDefaults());
        malformed.batchServer.expect(requestTo(BASE_URL + "/querybatch"))
                .andRespond(withSuccess("{bad json", MediaType.APPLICATION_JSON));
        OsvBatchResult malformedResult = malformed.client.queryDependencies(List.of(dep));
        assertThat(malformedResult.partialData()).isTrue();
        assertThat(malformedResult.results().get(0).status()).isEqualTo(OsvLookupStatus.UNAVAILABLE);
        assertThat(malformedResult.warnings()).anyMatch(w -> w.contains("invalid data"));
        malformed.batchServer.verify();

        Fixture timeout = createClient(singleThreadedDefaults());
        timeout.batchServer.expect(requestTo(BASE_URL + "/querybatch"))
                .andRespond(request -> {
                    throw new ResourceAccessException("Read timed out");
                });
        OsvBatchResult timeoutResult = timeout.client.queryDependencies(List.of(dep));
        assertThat(timeoutResult.partialData()).isTrue();
        assertThat(timeoutResult.results().get(0).status()).isEqualTo(OsvLookupStatus.UNAVAILABLE);
        assertThat(timeoutResult.warnings()).anyMatch(w -> w.contains("unreachable or timed out"));
        timeout.batchServer.verify();
    }

    @Test
    void flagsNextPageTokenAsTruncatedAndDoesNotCacheIt() {
        Fixture fixture = createClient(singleThreadedDefaults());
        ParsedDependency dep = dep("com.example", "many-vulns", "1.0.0");

        fixture.batchServer.expect(ExpectedCount.twice(), requestTo(BASE_URL + "/querybatch"))
                .andRespond(withSuccess("""
                        {
                          "results": [
                            { "vulns": [], "next_page_token": "page-2" }
                          ]
                        }
                        """, MediaType.APPLICATION_JSON));

        OsvBatchResult first = fixture.client.queryDependencies(List.of(dep));
        assertThat(first.partialData()).isTrue();
        assertThat(first.results().get(0).status()).isEqualTo(OsvLookupStatus.TRUNCATED);
        assertThat(first.warnings()).anyMatch(w -> w.contains("next_page_token"));

        // Truncated result must not be cached.
        OsvBatchResult second = fixture.client.queryDependencies(List.of(dep));
        assertThat(second.results().get(0).status()).isEqualTo(OsvLookupStatus.TRUNCATED);
        fixture.batchServer.verify();
    }

    @Test
    void enforcesMaxDependenciesAndMaxVulnDetailsCapsAndRejectsInvalidVulnIds() {
        OsvProperties capped = new OsvProperties(
                BASE_URL,
                Duration.ofHours(6),
                500,
                Duration.ofSeconds(3),
                Duration.ofSeconds(5),
                Duration.ofSeconds(3),
                Duration.ofSeconds(12),
                1,
                1,
                1);
        Fixture fixture = createClient(capped);
        ParsedDependency first = dep("com.example", "first", "1.0.0");
        ParsedDependency second = dep("com.example", "second", "1.0.0");

        fixture.batchServer.expect(ExpectedCount.once(), requestTo(BASE_URL + "/querybatch"))
                .andExpect(jsonPath("$.queries.length()").value(1))
                .andRespond(withSuccess("""
                        {
                          "results": [
                            {
                              "vulns": [
                                { "id": "GHSA-ok-1" },
                                { "id": "GHSA-capped-2" },
                                { "id": "../bad-id" }
                              ]
                            }
                          ]
                        }
                        """, MediaType.APPLICATION_JSON));

        fixture.detailServer.expect(ExpectedCount.once(), requestTo(BASE_URL + "/vulns/GHSA-ok-1"))
                .andRespond(withSuccess("""
                        { "id": "GHSA-ok-1", "summary": "Fetched", "database_specific": { "severity": "LOW" } }
                        """, MediaType.APPLICATION_JSON));

        OsvBatchResult result = fixture.client.queryDependencies(List.of(first, second));

        assertThat(result.partialData()).isTrue();
        assertThat(result.results().get(0).status()).isEqualTo(OsvLookupStatus.FOUND);
        assertThat(result.results().get(0).partialData()).isTrue();
        assertThat(result.results().get(0).vulnerabilities()).hasSize(1);
        assertThat(result.results().get(1).status()).isEqualTo(OsvLookupStatus.TRUNCATED);
        assertThat(result.warnings())
                .anyMatch(w -> w.contains("invalid vulnerability ID"))
                .anyMatch(w -> w.contains("detail cap"))
                .anyMatch(w -> w.contains("query cap"));
        fixture.batchServer.verify();
        fixture.detailServer.verify();
    }

    @Test
    void boundedCacheEvictsLeastRecentlyUsedEntry() {
        MutableClock clock = new MutableClock(FIXED_TIME);
        BoundedTtlCache<String, String> cache = new BoundedTtlCache<>(2, Duration.ofHours(6), clock);

        cache.put("a", "1");
        cache.put("b", "2");
        // Touch "a" so "b" becomes least recently used.
        assertThat(cache.get("a")).contains("1");
        cache.put("c", "3");

        assertThat(cache.size()).isEqualTo(2);
        assertThat(cache.get("a")).contains("1");
        assertThat(cache.get("b")).isEmpty();
        assertThat(cache.get("c")).contains("3");
    }

    private Fixture createClient(OsvProperties properties) {
        RestClient.Builder batchBuilder = RestClient.builder().baseUrl(properties.baseUrl());
        RestClient.Builder detailBuilder = RestClient.builder().baseUrl(properties.baseUrl());
        MockRestServiceServer batchServer = MockRestServiceServer.bindTo(batchBuilder).build();
        MockRestServiceServer detailServer = MockRestServiceServer.bindTo(detailBuilder).build();
        MutableClock clock = new MutableClock(FIXED_TIME);
        OsvClient client = new OsvClient(
                properties,
                batchBuilder.build(),
                detailBuilder.build(),
                objectMapper,
                clock,
                Executors.newSingleThreadExecutor());
        return new Fixture(client, batchServer, detailServer, clock);
    }

    private static OsvProperties singleThreadedDefaults() {
        return new OsvProperties(
                BASE_URL,
                Duration.ofHours(6),
                500,
                Duration.ofSeconds(3),
                Duration.ofSeconds(5),
                Duration.ofSeconds(3),
                Duration.ofSeconds(12),
                100,
                50,
                1);
    }

    private static ParsedDependency dep(String groupId, String artifactId, String version) {
        return new ParsedDependency(groupId, artifactId, version, true, VersionSource.EXPLICIT, "compile", false);
    }

    private record Fixture(
            OsvClient client,
            MockRestServiceServer batchServer,
            MockRestServiceServer detailServer,
            MutableClock clock) {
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
