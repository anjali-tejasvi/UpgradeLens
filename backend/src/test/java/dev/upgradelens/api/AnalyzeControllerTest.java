package dev.upgradelens.api;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.LocalDate;
import java.util.List;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.upgradelens.client.EndOfLifeClient;
import dev.upgradelens.client.EolLookupResult;
import dev.upgradelens.client.EolLookupStatus;
import dev.upgradelens.client.EolProduct;
import dev.upgradelens.client.MavenCentralClient;
import dev.upgradelens.client.MavenCentralMetadataResult;
import dev.upgradelens.client.OsvAffectedPackage;
import dev.upgradelens.client.OsvAffectedRange;
import dev.upgradelens.client.OsvBatchResult;
import dev.upgradelens.client.OsvClient;
import dev.upgradelens.client.OsvDependencyResult;
import dev.upgradelens.client.OsvVulnerabilityDetail;
import dev.upgradelens.model.AnalyzeRequest;
import dev.upgradelens.model.Severity;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class AnalyzeControllerTest {

    private static final String SAMPLE_POM = """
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
                  <groupId>org.springframework.boot</groupId>
                  <artifactId>spring-boot-starter-web</artifactId>
                </dependency>
                <dependency>
                  <groupId>com.fasterxml.jackson.core</groupId>
                  <artifactId>jackson-databind</artifactId>
                  <version>2.13.3</version>
                </dependency>
              </dependencies>
            </project>
            """;

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @MockitoBean
    private EndOfLifeClient endOfLifeClient;

    @MockitoBean
    private OsvClient osvClient;

    @MockitoBean
    private MavenCentralClient mavenCentralClient;

    @Test
    void analyzeReturnsFullReportWithStubbedUpstreams() throws Exception {
        when(endOfLifeClient.lookup(EolProduct.JAVA, "11")).thenReturn(new EolLookupResult(
                EolProduct.JAVA, "11", EolLookupStatus.FOUND, "11", "11.0.25", "21",
                true, LocalDate.of(2026, 9, 30), true, null));
        when(endOfLifeClient.lookup(EolProduct.SPRING_BOOT, "2.7.14")).thenReturn(new EolLookupResult(
                EolProduct.SPRING_BOOT, "2.7.14", EolLookupStatus.FOUND, "2.7", "2.7.18", "4.1.2",
                true, LocalDate.of(2023, 6, 30), false, null));

        OsvVulnerabilityDetail jacksonVuln = new OsvVulnerabilityDetail(
                "GHSA-jjjh-jjxp-wpff",
                List.of("CVE-2022-42003"),
                "Deep wrapper array nesting causes DoS",
                Severity.HIGH,
                null,
                List.of(new OsvAffectedPackage(
                        "Maven", null, "pkg:maven/com.fasterxml.jackson.core/jackson-databind",
                        List.of(new OsvAffectedRange("ECOSYSTEM",
                                List.of(new OsvAffectedRange.OsvRangeEvent(null, "2.13.4.2", null)))),
                        List.of())),
                List.of(),
                "https://osv.dev/vulnerability/GHSA-jjjh-jjxp-wpff");

        when(osvClient.queryDependencies(anyList(), org.mockito.ArgumentMatchers.any())).thenReturn(new OsvBatchResult(
                List.of(
                        OsvDependencyResult.clean("org.springframework.boot", "spring-boot-starter-web", "2.7.14"),
                        OsvDependencyResult.found("com.fasterxml.jackson.core", "jackson-databind", "2.13.3",
                                List.of(jacksonVuln), false, List.of())),
                false,
                List.of()));
        when(mavenCentralClient.lookup("org.springframework.boot", "spring-boot-starter-web"))
                .thenReturn(MavenCentralMetadataResult.found(
                        "org.springframework.boot:spring-boot-starter-web", "4.1.2", List.of("2.7.14", "4.1.2")));
        when(mavenCentralClient.lookup("com.fasterxml.jackson.core", "jackson-databind"))
                .thenReturn(MavenCentralMetadataResult.found(
                        "com.fasterxml.jackson.core:jackson-databind", "2.18.2", List.of("2.13.3", "2.18.2")));

        mockMvc.perform(post("/api/v1/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new AnalyzeRequest(SAMPLE_POM))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.analyzedAt").isNotEmpty())
                .andExpect(jsonPath("$.partialData").value(false))
                .andExpect(jsonPath("$.warnings").isEmpty())
                .andExpect(jsonPath("$.runtime.java.currentVersion").value("11"))
                .andExpect(jsonPath("$.runtime.java.risk").value("RED"))
                .andExpect(jsonPath("$.runtime.springBoot.currentVersion").value("2.7.14"))
                .andExpect(jsonPath("$.runtime.springBoot.risk").value("RED"))
                .andExpect(jsonPath("$.summary.totalDependencies").value(2))
                .andExpect(jsonPath("$.summary.orange").value(1))
                .andExpect(jsonPath("$.summary.green").value(1))
                .andExpect(jsonPath("$.summary.totalVulnerabilities").value(1))
                .andExpect(jsonPath("$.dependencies[0].artifactId").value("jackson-databind"))
                .andExpect(jsonPath("$.dependencies[0].risk").value("ORANGE"))
                .andExpect(jsonPath("$.dependencies[0].fixedVersion").value("2.13.4.2"))
                .andExpect(jsonPath("$.dependencies[0].latestStableVersion").value("2.18.2"))
                .andExpect(jsonPath("$.dependencies[0].majorVersionBehind").value(false))
                .andExpect(jsonPath("$.dependencies[0].vulnerabilities[0].cvssScore").isEmpty())
                .andExpect(jsonPath("$.dependencies[1].artifactId").value("spring-boot-starter-web"))
                .andExpect(jsonPath("$.dependencies[1].risk").value("GREEN"))
                .andExpect(jsonPath("$.dependencies[1].latestStableVersion").value("4.1.2"))
                .andExpect(jsonPath("$.dependencies[1].majorVersionBehind").value(true))
                .andExpect(jsonPath("$.roadmap.length()").value(3))
                .andExpect(jsonPath("$.roadmap[0].phase").value("RUNTIME"))
                .andExpect(jsonPath("$.roadmap[1].isIntermediateStep").value(true))
                .andExpect(jsonPath("$.roadmap[2].toVersion").value("4.1.2"))
                .andExpect(jsonPath("$.fixFirst.length()").value(1))
                .andExpect(jsonPath("$.fixFirst[0].dependency").value("com.fasterxml.jackson.core:jackson-databind"))
                .andExpect(jsonPath("$.fixFirst[0].currentVersion").value("2.13.3"))
                .andExpect(jsonPath("$.fixFirst[0].latestStableVersion").value("2.18.2"))
                .andExpect(jsonPath("$.fixFirst[0].risk").value("ORANGE"))
                .andExpect(jsonPath("$.fixFirst[0].reason").value(containsString("CVE-2022-42003")));
    }

    @Test
    void analyzeReturnsPartialDataWhenOneUpstreamFails() throws Exception {
        when(endOfLifeClient.lookup(EolProduct.JAVA, "11"))
                .thenReturn(EolLookupResult.unavailable(EolProduct.JAVA, "11", "endoflife.date returned HTTP 404 for product 'java'."));
        when(endOfLifeClient.lookup(EolProduct.SPRING_BOOT, "2.7.14")).thenReturn(new EolLookupResult(
                EolProduct.SPRING_BOOT, "2.7.14", EolLookupStatus.FOUND, "2.7", "2.7.18", "4.1.2",
                true, LocalDate.of(2023, 6, 30), false, null));
        when(osvClient.queryDependencies(anyList(), org.mockito.ArgumentMatchers.any())).thenReturn(new OsvBatchResult(
                List.of(
                        OsvDependencyResult.clean("org.springframework.boot", "spring-boot-starter-web", "2.7.14"),
                        OsvDependencyResult.clean("com.fasterxml.jackson.core", "jackson-databind", "2.13.3")),
                false,
                List.of()));
        when(mavenCentralClient.lookup("org.springframework.boot", "spring-boot-starter-web"))
                .thenReturn(MavenCentralMetadataResult.found(
                        "org.springframework.boot:spring-boot-starter-web", "4.1.2", List.of("4.1.2")));
        when(mavenCentralClient.lookup("com.fasterxml.jackson.core", "jackson-databind"))
                .thenReturn(MavenCentralMetadataResult.unavailable(
                        "com.fasterxml.jackson.core:jackson-databind", "Maven Central returned HTTP 500."));

        mockMvc.perform(post("/api/v1/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new AnalyzeRequest(SAMPLE_POM))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.partialData").value(true))
                .andExpect(jsonPath("$.warnings[0]").value(containsString("404")))
                .andExpect(jsonPath("$.runtime.java.risk").value("UNKNOWN"))
                .andExpect(jsonPath("$.runtime.springBoot.risk").value("RED"));
    }

    @Test
    void returnsProblemDetailFor400Cases() throws Exception {
        // Empty input -> 400 EMPTY_INPUT
        mockMvc.perform(post("/api/v1/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"pomXml\":\"   \"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("EMPTY_INPUT"))
                .andExpect(jsonPath("$.status").value(400));

        // Bad JSON -> 400 BAD_REQUEST
        mockMvc.perform(post("/api/v1/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{not-json"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("BAD_REQUEST"))
                .andExpect(jsonPath("$.status").value(400));

        // Malformed XML -> 400 INVALID_XML with line/column
        mockMvc.perform(post("/api/v1/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new AnalyzeRequest("<project>\n<broken></project>"))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_XML"))
                .andExpect(jsonPath("$.detail").value(containsString("line")));

        // Missing <project> root -> 400 NOT_A_POM
        mockMvc.perform(post("/api/v1/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new AnalyzeRequest("<settings></settings>"))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("NOT_A_POM"))
                .andExpect(jsonPath("$.status").value(400));
    }

    @Test
    void returns413ForBodyOver600KbAndPomXmlOver512Kb() throws Exception {
        // 1. pomXml > 512 KB inside a < 600 KB JSON body
        String over512Kb = "<project>" + "a".repeat(513 * 1024) + "</project>";
        mockMvc.perform(post("/api/v1/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new AnalyzeRequest(over512Kb))))
                .andExpect(status().isPayloadTooLarge())
                .andExpect(jsonPath("$.code").value("PAYLOAD_TOO_LARGE"))
                .andExpect(jsonPath("$.status").value(413));

        // 2. HTTP body > 600 KB rejected by RequestBodySizeLimitFilter before JSON deserialization
        String over600KbBody = "{\"pomXml\":\"" + "a".repeat(605 * 1024) + "\"}";
        mockMvc.perform(post("/api/v1/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(over600KbBody))
                .andExpect(status().isPayloadTooLarge())
                .andExpect(jsonPath("$.code").value("PAYLOAD_TOO_LARGE"))
                .andExpect(jsonPath("$.status").value(413));
    }

    @Test
    void returns502WhenAllAttemptedUpstreamsFailAnd500WithoutStackTraceOnUnexpectedError() throws Exception {
        when(endOfLifeClient.lookup(EolProduct.JAVA, "11"))
                .thenReturn(EolLookupResult.unavailable(EolProduct.JAVA, "11", "down"));
        when(endOfLifeClient.lookup(EolProduct.SPRING_BOOT, "2.7.14"))
                .thenReturn(EolLookupResult.unavailable(EolProduct.SPRING_BOOT, "2.7.14", "down"));
        when(osvClient.queryDependencies(anyList(), org.mockito.ArgumentMatchers.any())).thenReturn(new OsvBatchResult(
                List.of(OsvDependencyResult.unavailable("com.example", "a", "1.0.0", "down")),
                true,
                List.of("down")));

        mockMvc.perform(post("/api/v1/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new AnalyzeRequest(SAMPLE_POM))))
                .andExpect(status().isBadGateway())
                .andExpect(jsonPath("$.code").value("UPSTREAM_UNAVAILABLE"))
                .andExpect(jsonPath("$.status").value(502));

        // Unexpected internal error -> 500 INTERNAL_ERROR, no stack trace
        when(endOfLifeClient.lookup(EolProduct.JAVA, "11"))
                .thenThrow(new IllegalStateException("secret internal boom"));

        mockMvc.perform(post("/api/v1/analyze")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new AnalyzeRequest(SAMPLE_POM))))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.code").value("INTERNAL_ERROR"))
                .andExpect(jsonPath("$.status").value(500))
                .andExpect(jsonPath("$.detail").value(not(containsString("IllegalStateException"))))
                .andExpect(jsonPath("$.detail").value(not(containsString("secret internal boom"))));
    }
}
