package dev.upgradelens.client;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withResourceNotFound;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withServerError;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

import dev.upgradelens.config.MavenCentralProperties;
import dev.upgradelens.parser.HardenedXmlParser;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.ExpectedCount;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;

class MavenCentralClientTest {

    private static final String BASE_URL = "https://repo1.maven.org/maven2";
    private static final Instant FIXED_TIME = Instant.parse("2026-12-28T00:00:00Z");

    private final HardenedXmlParser xmlParser = new HardenedXmlParser();

    @Test
    void fetchesParsesDeduplicatesFiltersPreReleasesAndSortsVersionsWithSlashedGroupId() {
        String metadataXml = """
                <?xml version="1.0" encoding="UTF-8"?>
                <metadata>
                  <groupId>org.apache.commons</groupId>
                  <artifactId>commons-text</artifactId>
                  <versioning>
                    <latest>2.0.0-RC1</latest>
                    <release>1.12.0</release>
                    <versions>
                      <version>1.10.0</version>
                      <version>1.9</version>
                      <version>1.10.0-alpha1</version>
                      <version>1.12.0</version>
                      <version>1.9</version>
                      <version>1.11.0-beta.2</version>
                      <version>2.0.0-RC1</version>
                      <version>2.0.0-M1</version>
                      <version>2.0.0-SNAPSHOT</version>
                      <version>1.10.0-cr1</version>
                      <version>1.10.0-preview</version>
                      <version>1.10.0-dev</version>
                      <version>1.10.0-ea</version>
                      <version>1.10.0-milestone1</version>
                      <version>1.2</version>
                    </versions>
                  </versioning>
                </metadata>
                """;

        Fixture fixture = createClient(MavenCentralProperties.defaults());
        fixture.server.expect(ExpectedCount.once(),
                        requestTo(BASE_URL + "/org/apache/commons/commons-text/maven-metadata.xml"))
                .andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess(metadataXml, MediaType.APPLICATION_XML));

        MavenCentralMetadataResult result = fixture.client.lookup("org.apache.commons", "commons-text");

        assertThat(result.status()).isEqualTo(MavenCentralLookupStatus.FOUND);
        assertThat(result.coordinate()).isEqualTo("org.apache.commons:commons-text");
        assertThat(result.latestStableVersion()).isEqualTo("1.12.0");
        assertThat(result.stableVersions()).containsExactly("1.2", "1.9", "1.10.0", "1.12.0");
        assertThat(result.warning()).isNull();
        fixture.server.verify();
    }

    @Test
    void returnsNullLatestVersionWhenMetadataHasOnlyPreReleases() {
        String preReleaseOnlyXml = """
                <metadata>
                  <groupId>com.example</groupId>
                  <artifactId>preview-lib</artifactId>
                  <versioning>
                    <versions>
                      <version>1.0.0-alpha1</version>
                      <version>1.0.0-beta2</version>
                      <version>1.0.0-RC1</version>
                      <version>1.0.0-SNAPSHOT</version>
                    </versions>
                  </versioning>
                </metadata>
                """;

        Fixture fixture = createClient(MavenCentralProperties.defaults());
        fixture.server.expect(ExpectedCount.once(),
                        requestTo(BASE_URL + "/com/example/preview-lib/maven-metadata.xml"))
                .andRespond(withSuccess(preReleaseOnlyXml, MediaType.APPLICATION_XML));

        MavenCentralMetadataResult result = fixture.client.lookup("com.example", "preview-lib");

        assertThat(result.status()).isEqualTo(MavenCentralLookupStatus.FOUND);
        assertThat(result.latestStableVersion()).isNull();
        assertThat(result.stableVersions()).isEmpty();
        assertThat(result.warning()).isNull();
        fixture.server.verify();
    }

    @Test
    void handles404ServerErrorTimeoutMalformedXmlXxeAndOversizedResponsesSafely() {
        // 404
        Fixture notFound = createClient(MavenCentralProperties.defaults());
        notFound.server.expect(requestTo(BASE_URL + "/com/example/missing/maven-metadata.xml"))
                .andRespond(withResourceNotFound());
        MavenCentralMetadataResult r404 = notFound.client.lookup("com.example", "missing");
        assertThat(r404.status()).isEqualTo(MavenCentralLookupStatus.UNAVAILABLE);
        assertThat(r404.latestStableVersion()).isNull();
        assertThat(r404.stableVersions()).isEmpty();
        assertThat(r404.warning()).contains("HTTP 404");
        notFound.server.verify();

        // 500
        Fixture serverErr = createClient(MavenCentralProperties.defaults());
        serverErr.server.expect(requestTo(BASE_URL + "/com/example/err/maven-metadata.xml"))
                .andRespond(withServerError());
        MavenCentralMetadataResult r500 = serverErr.client.lookup("com.example", "err");
        assertThat(r500.status()).isEqualTo(MavenCentralLookupStatus.UNAVAILABLE);
        assertThat(r500.latestStableVersion()).isNull();
        assertThat(r500.stableVersions()).isEmpty();
        assertThat(r500.warning()).contains("HTTP 500");
        serverErr.server.verify();

        // Timeout
        Fixture timeout = createClient(MavenCentralProperties.defaults());
        timeout.server.expect(requestTo(BASE_URL + "/com/example/slow/maven-metadata.xml"))
                .andRespond(req -> {
                    throw new ResourceAccessException("Read timed out");
                });
        MavenCentralMetadataResult rTimeout = timeout.client.lookup("com.example", "slow");
        assertThat(rTimeout.status()).isEqualTo(MavenCentralLookupStatus.UNAVAILABLE);
        assertThat(rTimeout.warning()).contains("unreachable or timed out");
        timeout.server.verify();

        // Malformed XML
        Fixture malformed = createClient(MavenCentralProperties.defaults());
        malformed.server.expect(requestTo(BASE_URL + "/com/example/broken/maven-metadata.xml"))
                .andRespond(withSuccess("<metadata><versioning><versions><version>1.0", MediaType.APPLICATION_XML));
        MavenCentralMetadataResult rMalformed = malformed.client.lookup("com.example", "broken");
        assertThat(rMalformed.status()).isEqualTo(MavenCentralLookupStatus.UNAVAILABLE);
        assertThat(rMalformed.latestStableVersion()).isNull();
        assertThat(rMalformed.stableVersions()).isEmpty();
        assertThat(rMalformed.warning()).contains("invalid metadata XML");
        malformed.server.verify();

        // XXE payload
        String xxePayload = """
                <?xml version="1.0" encoding="UTF-8"?>
                <!DOCTYPE metadata [
                  <!ENTITY xxe SYSTEM "file:///etc/passwd">
                ]>
                <metadata><versioning><versions><version>&xxe;</version></versions></versioning></metadata>
                """;
        Fixture xxe = createClient(MavenCentralProperties.defaults());
        xxe.server.expect(requestTo(BASE_URL + "/com/example/xxe/maven-metadata.xml"))
                .andRespond(withSuccess(xxePayload, MediaType.APPLICATION_XML));
        MavenCentralMetadataResult rXxe = xxe.client.lookup("com.example", "xxe");
        assertThat(rXxe.status()).isEqualTo(MavenCentralLookupStatus.UNAVAILABLE);
        assertThat(rXxe.latestStableVersion()).isNull();
        assertThat(rXxe.stableVersions()).isEmpty();
        assertThat(rXxe.warning()).contains("invalid metadata XML");
        xxe.server.verify();

        // Oversized response
        MavenCentralProperties tinyLimit = new MavenCentralProperties(
                BASE_URL, Duration.ofHours(6), 500, Duration.ofSeconds(3), Duration.ofSeconds(4), 64);
        Fixture oversized = createClient(tinyLimit);
        String bigBody = "<metadata><versioning><versions>"
                + "<version>1.0.0</version>".repeat(10)
                + "</versions></versioning></metadata>";
        oversized.server.expect(requestTo(BASE_URL + "/com/example/big/maven-metadata.xml"))
                .andRespond(withSuccess(bigBody, MediaType.APPLICATION_XML));
        MavenCentralMetadataResult rBig = oversized.client.lookup("com.example", "big");
        assertThat(rBig.status()).isEqualTo(MavenCentralLookupStatus.UNAVAILABLE);
        assertThat(rBig.latestStableVersion()).isNull();
        assertThat(rBig.stableVersions()).isEmpty();
        assertThat(rBig.warning()).contains("exceeded 64 bytes");
        oversized.server.verify();
    }

    @Test
    void invalidCoordinatesMakeNoHttpCall() {
        Fixture fixture = createClient(MavenCentralProperties.defaults());

        MavenCentralMetadataResult traversal = fixture.client.lookup("com..example", "lib");
        MavenCentralMetadataResult slash = fixture.client.lookup("com/example", "lib");
        MavenCentralMetadataResult placeholder = fixture.client.lookup("com.example", "${artifact}");
        MavenCentralMetadataResult leadingDot = fixture.client.lookup(".com.example", "lib");
        MavenCentralMetadataResult blank = fixture.client.lookup("com.example", " ");

        for (MavenCentralMetadataResult res : new MavenCentralMetadataResult[] {
                traversal, slash, placeholder, leadingDot, blank}) {
            assertThat(res.status()).isEqualTo(MavenCentralLookupStatus.SKIPPED);
            assertThat(res.latestStableVersion()).isNull();
            assertThat(res.stableVersions()).isEmpty();
            assertThat(res.warning()).contains("invalid Maven coordinates");
        }
        // MockRestServiceServer has zero expectations; verify confirms zero HTTP requests were made.
        fixture.server.verify();
    }

    @Test
    void cachesSuccessfulLookupsForTtlAndDoesNotCacheFailures() {
        String okXml = """
                <metadata>
                  <versioning>
                    <versions>
                      <version>1.0.0</version>
                      <version>1.1.0</version>
                    </versions>
                  </versioning>
                </metadata>
                """;

        Fixture fixture = createClient(MavenCentralProperties.defaults());
        // First call fails (500) -> not cached. Second call succeeds -> cached for 6h.
        // Third call after 5h59m hits cache. Fourth call after TTL expires fetches again.
        fixture.server.expect(ExpectedCount.once(),
                        requestTo(BASE_URL + "/com/example/cached/maven-metadata.xml"))
                .andRespond(withServerError());
        fixture.server.expect(ExpectedCount.twice(),
                        requestTo(BASE_URL + "/com/example/cached/maven-metadata.xml"))
                .andRespond(withSuccess(okXml, MediaType.APPLICATION_XML));

        MavenCentralMetadataResult failed = fixture.client.lookup("com.example", "cached");
        assertThat(failed.status()).isEqualTo(MavenCentralLookupStatus.UNAVAILABLE);

        MavenCentralMetadataResult firstOk = fixture.client.lookup("com.example", "cached");
        assertThat(firstOk.status()).isEqualTo(MavenCentralLookupStatus.FOUND);
        assertThat(firstOk.latestStableVersion()).isEqualTo("1.1.0");

        fixture.clock.advance(Duration.ofHours(5).plusMinutes(59));
        MavenCentralMetadataResult cachedHit = fixture.client.lookup("com.example", "cached");
        assertThat(cachedHit.status()).isEqualTo(MavenCentralLookupStatus.FOUND);
        assertThat(cachedHit.latestStableVersion()).isEqualTo("1.1.0");

        fixture.clock.advance(Duration.ofMinutes(2));
        MavenCentralMetadataResult refreshed = fixture.client.lookup("com.example", "cached");
        assertThat(refreshed.status()).isEqualTo(MavenCentralLookupStatus.FOUND);
        assertThat(refreshed.latestStableVersion()).isEqualTo("1.1.0");

        fixture.server.verify();
    }

    private Fixture createClient(MavenCentralProperties properties) {
        RestClient.Builder builder = RestClient.builder().baseUrl(properties.baseUrl());
        MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
        MutableClock clock = new MutableClock(FIXED_TIME);
        MavenCentralClient client = new MavenCentralClient(properties, builder.build(), xmlParser, clock);
        return new Fixture(client, server, clock);
    }

    private record Fixture(MavenCentralClient client, MockRestServiceServer server, MutableClock clock) {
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
