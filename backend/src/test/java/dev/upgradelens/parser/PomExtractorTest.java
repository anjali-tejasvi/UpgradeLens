package dev.upgradelens.parser;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import dev.upgradelens.model.VersionSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class PomExtractorTest {

    private final PomExtractor extractor = new PomExtractor(new HardenedXmlParser());

    @Test
    void parsesSampleLegacyBoot27Pom() throws IOException {
        Path samplePath = Path.of("..", "samples", "legacy-boot-2.7.pom.xml");
        String xml = Files.readString(samplePath);

        ParsedPom parsed = extractor.extract(xml);

        assertThat(parsed.javaVersion()).isEqualTo("11");
        assertThat(parsed.springBootVersion()).isEqualTo("2.7.14");
        assertThat(parsed.warnings()).isEmpty();
        assertThat(parsed.dependencies()).containsExactly(
                new ParsedDependency("org.springframework.boot", "spring-boot-starter-web",
                        "2.7.14", true, VersionSource.BOM_MANAGED, "compile", false),
                new ParsedDependency("org.springframework.boot", "spring-boot-starter-security",
                        "2.7.14", true, VersionSource.BOM_MANAGED, "compile", false),
                new ParsedDependency("com.fasterxml.jackson.core", "jackson-databind",
                        "2.13.3", true, VersionSource.EXPLICIT, "compile", false),
                new ParsedDependency("org.apache.logging.log4j", "log4j-core",
                        "2.14.1", true, VersionSource.EXPLICIT, "compile", false),
                new ParsedDependency("org.apache.commons", "commons-text",
                        "1.9", true, VersionSource.PROPERTY, "compile", false),
                new ParsedDependency("com.google.guava", "guava",
                        "31.1-jre", true, VersionSource.DEPENDENCY_MANAGEMENT, "compile", false),
                new ParsedDependency("org.springframework.boot", "spring-boot-starter-test",
                        "2.7.14", true, VersionSource.BOM_MANAGED, "test", false));
    }

    @Test
    void infersBomManagedVersionForSpringBootStartersAndBootGroup() {
        String pom = """
                <project>
                  <parent>
                    <groupId>org.springframework.boot</groupId>
                    <artifactId>spring-boot-starter-parent</artifactId>
                    <version>3.2.5</version>
                  </parent>
                  <dependencies>
                    <dependency>
                      <groupId>org.springframework.boot</groupId>
                      <artifactId>spring-boot-starter-web</artifactId>
                    </dependency>
                    <dependency>
                      <groupId>org.springframework.boot</groupId>
                      <artifactId>spring-boot-actuator</artifactId>
                    </dependency>
                    <dependency>
                      <groupId>com.example</groupId>
                      <artifactId>unmanaged-lib</artifactId>
                    </dependency>
                  </dependencies>
                </project>
                """;

        ParsedPom parsed = extractor.extract(pom);

        assertThat(parsed.springBootVersion()).isEqualTo("3.2.5");
        assertThat(parsed.dependencies()).containsExactly(
                new ParsedDependency("org.springframework.boot", "spring-boot-starter-web",
                        "3.2.5", true, VersionSource.BOM_MANAGED, "compile", false),
                new ParsedDependency("org.springframework.boot", "spring-boot-actuator",
                        "3.2.5", true, VersionSource.BOM_MANAGED, "compile", false),
                new ParsedDependency("com.example", "unmanaged-lib",
                        null, false, VersionSource.UNRESOLVED, "compile", false));
        assertThat(parsed.warnings()).hasSize(1);
        assertThat(parsed.warnings().get(0)).contains("com.example:unmanaged-lib");
    }

    @Test
    void resolvesPropertiesIncludingProjectAndParentVersion() {
        String pom = """
                <project>
                  <parent>
                    <groupId>org.springframework.boot</groupId>
                    <artifactId>spring-boot-starter-parent</artifactId>
                    <version>2.7.14</version>
                  </parent>
                  <version>1.4.0</version>
                  <properties>
                    <nested.base>2.13</nested.base>
                    <jackson.version>${nested.base}.3</jackson.version>
                  </properties>
                  <dependencies>
                    <dependency>
                      <groupId>com.fasterxml.jackson.core</groupId>
                      <artifactId>jackson-databind</artifactId>
                      <version>${jackson.version}</version>
                    </dependency>
                    <dependency>
                      <groupId>com.example</groupId>
                      <artifactId>sibling-module</artifactId>
                      <version>${project.version}</version>
                    </dependency>
                    <dependency>
                      <groupId>com.example</groupId>
                      <artifactId>parent-aligned</artifactId>
                      <version>${project.parent.version}</version>
                    </dependency>
                  </dependencies>
                </project>
                """;

        ParsedPom parsed = extractor.extract(pom);

        assertThat(parsed.warnings()).isEmpty();
        assertThat(parsed.dependencies()).containsExactly(
                new ParsedDependency("com.fasterxml.jackson.core", "jackson-databind",
                        "2.13.3", true, VersionSource.PROPERTY, "compile", false),
                new ParsedDependency("com.example", "sibling-module",
                        "1.4.0", true, VersionSource.PROPERTY, "compile", false),
                new ParsedDependency("com.example", "parent-aligned",
                        "2.7.14", true, VersionSource.PROPERTY, "compile", false));
    }

    @Test
    void detectsCircularPropertiesAndEnforcesMaxDepth() {
        String pom = """
                <project>
                  <properties>
                    <cycle.a>${cycle.b}</cycle.a>
                    <cycle.b>${cycle.a}</cycle.b>
                    <d0>${d1}</d0>
                    <d1>${d2}</d1>
                    <d2>${d3}</d2>
                    <d3>${d4}</d3>
                    <d4>${d5}</d4>
                    <d5>${d6}</d5>
                    <d6>1.0.0</d6>
                  </properties>
                  <dependencies>
                    <dependency>
                      <groupId>com.example</groupId>
                      <artifactId>cyclic-lib</artifactId>
                      <version>${cycle.a}</version>
                    </dependency>
                    <dependency>
                      <groupId>com.example</groupId>
                      <artifactId>deep-lib</artifactId>
                      <version>${d0}</version>
                    </dependency>
                    <dependency>
                      <groupId>com.example</groupId>
                      <artifactId>missing-prop-lib</artifactId>
                      <version>${does.not.exist}</version>
                    </dependency>
                  </dependencies>
                </project>
                """;

        ParsedPom parsed = extractor.extract(pom);

        assertThat(parsed.dependencies()).allSatisfy(dep -> {
            assertThat(dep.versionResolved()).isFalse();
            assertThat(dep.versionSource()).isEqualTo(VersionSource.UNRESOLVED);
        });
        assertThat(parsed.warnings())
                .anyMatch(w -> w.contains("Circular property reference"))
                .anyMatch(w -> w.contains("maximum depth of 5"))
                .anyMatch(w -> w.contains("does.not.exist"));
    }

    @ParameterizedTest
    @CsvSource({
            "1.8, 8",
            "1.7, 7",
            "1.8.0_392, 8",
            "11, 11",
            "17.0.2, 17",
            "21.0.5+1, 21"
    })
    void normalizesJavaVersions(String rawVersion, String expected) {
        String pom = """
                <project>
                  <properties>
                    <java.version>%s</java.version>
                  </properties>
                </project>
                """.formatted(rawVersion);

        ParsedPom parsed = extractor.extract(pom);

        assertThat(parsed.javaVersion()).isEqualTo(expected);
        assertThat(parsed.warnings()).isEmpty();
    }

    @Test
    void rejectsValidXmlWithoutProjectRoot() {
        assertThatThrownBy(() -> extractor.extract("<settings><offline>true</offline></settings>"))
                .isInstanceOf(NotAPomException.class)
                .hasMessageContaining("<project>");
    }

    @Test
    void warnsOnInvalidCoordinatesAndVersionRangesAndMarksNotResolved() {
        String pom = """
                <project>
                  <dependencies>
                    <dependency>
                      <groupId>com.bad/../evil</groupId>
                      <artifactId>lib-a</artifactId>
                      <version>1.0.0</version>
                    </dependency>
                    <dependency>
                      <groupId>com.example</groupId>
                      <artifactId>bad artifact</artifactId>
                      <version>1.0.0</version>
                    </dependency>
                    <dependency>
                      <groupId>com.example</groupId>
                      <artifactId>range-lib</artifactId>
                      <version>[1.0,2.0)</version>
                    </dependency>
                  </dependencies>
                </project>
                """;

        ParsedPom parsed = extractor.extract(pom);

        assertThat(parsed.dependencies()).hasSize(3);
        assertThat(parsed.dependencies()).allSatisfy(dep -> assertThat(dep.versionResolved()).isFalse());
        assertThat(parsed.warnings())
                .anyMatch(w -> w.contains("Invalid groupId"))
                .anyMatch(w -> w.contains("Invalid artifactId"))
                .anyMatch(w -> w.contains("version ranges"));
    }

    @Test
    void keepsDependencyManagementSeparateFromDirectDependenciesAndSkipsProfilesAndPlugins() {
        String pom = """
                <project>
                  <dependencyManagement>
                    <dependencies>
                      <dependency>
                        <groupId>com.example</groupId>
                        <artifactId>managed-only</artifactId>
                        <version>9.9.9</version>
                      </dependency>
                      <dependency>
                        <groupId>com.google.guava</groupId>
                        <artifactId>guava</artifactId>
                        <version>32.1.3-jre</version>
                      </dependency>
                    </dependencies>
                  </dependencyManagement>
                  <dependencies>
                    <dependency>
                      <groupId>com.google.guava</groupId>
                      <artifactId>guava</artifactId>
                    </dependency>
                  </dependencies>
                  <build>
                    <plugins>
                      <plugin>
                        <groupId>org.apache.maven.plugins</groupId>
                        <artifactId>maven-compiler-plugin</artifactId>
                        <dependencies>
                          <dependency>
                            <groupId>com.example</groupId>
                            <artifactId>plugin-only</artifactId>
                            <version>1.0.0</version>
                          </dependency>
                        </dependencies>
                      </plugin>
                    </plugins>
                  </build>
                  <profiles>
                    <profile>
                      <id>dev</id>
                      <dependencies>
                        <dependency>
                          <groupId>com.example</groupId>
                          <artifactId>profile-only</artifactId>
                          <version>1.0.0</version>
                        </dependency>
                      </dependencies>
                    </profile>
                  </profiles>
                </project>
                """;

        ParsedPom parsed = extractor.extract(pom);

        assertThat(parsed.dependencies()).containsExactly(
                new ParsedDependency("com.google.guava", "guava",
                        "32.1.3-jre", true, VersionSource.DEPENDENCY_MANAGEMENT, "compile", false));
        assertThat(parsed.warnings()).isEmpty();
    }

    @Test
    void keepsLastDuplicateCoordinateAndPreservesTestAndOptionalFlags() {
        String pom = """
                <project>
                  <dependencies>
                    <dependency>
                      <groupId>com.example</groupId>
                      <artifactId>dup-lib</artifactId>
                      <version>1.0.0</version>
                    </dependency>
                    <dependency>
                      <groupId>org.junit.jupiter</groupId>
                      <artifactId>junit-jupiter</artifactId>
                      <version>5.10.2</version>
                      <scope>test</scope>
                    </dependency>
                    <dependency>
                      <groupId>com.example</groupId>
                      <artifactId>dup-lib</artifactId>
                      <version>2.0.0</version>
                      <optional>true</optional>
                    </dependency>
                  </dependencies>
                </project>
                """;

        ParsedPom parsed = extractor.extract(pom);

        assertThat(parsed.dependencies()).containsExactly(
                new ParsedDependency("org.junit.jupiter", "junit-jupiter",
                        "5.10.2", true, VersionSource.EXPLICIT, "test", false),
                new ParsedDependency("com.example", "dup-lib",
                        "2.0.0", true, VersionSource.EXPLICIT, "compile", true));
        assertThat(parsed.warnings()).hasSize(1);
        assertThat(parsed.warnings().get(0)).contains("Duplicate dependency 'com.example:dup-lib'");
    }
}
