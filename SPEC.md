# UpgradeLens — MVP Specification

## 1. Goal & Scope

UpgradeLens is a stateless weekend MVP web app. Developers paste a Maven `pom.xml` and immediately get EOL status, known CVEs, per-dependency risk scores, an ordered upgrade roadmap with breaking-change warnings, and a copyable Markdown report.

**Stack:** React + TypeScript + Vite (`frontend/`), Spring Boot 3.x + Java 17+ (`backend/`), no database, no authentication.

**External APIs (free, no key required):**
- `endoflife.date` v1: `GET https://endoflife.date/api/v1/products/{product}` — Java & Spring Boot (plus curated libs) support dates and EOL status (follows `301`, 6h in-memory cache; note 404 bodies are HTML).
- `OSV.dev`: `POST https://api.osv.dev/v1/querybatch` (chunks of ≤1000 purls, returns `{id, modified}` stubs only) + bounded-concurrency `GET https://api.osv.dev/v1/vulns/{id}` (max 6 concurrent) — CVEs, CVSS, severity, and fixed versions.
- Maven Central: `GET https://repo1.maven.org/maven2/{groupPath}/{artifactId}/maven-metadata.xml` — latest release version for arbitrary dependencies to detect major-version lag (6h in-memory cache, 3s timeout, max 6 concurrent).

**Non-goals (MVP):** No Gradle support, no multi-module/remote parent POM resolution, no transitive dependency tree resolution, no login/history/persistence, no automated PRs or code rewriting.

---

## 2. User Flow

1. User opens UpgradeLens and pastes a `pom.xml` (or clicks **Load sample** with a legacy Spring Boot 2.7 / Java 11 example).
2. User clicks **Analyze** → frontend calls `POST /api/v1/analyze`.
3. App displays:
   - **Runtime summary cards:** Java & Spring Boot detected versions, EOL status, support end date, latest line.
   - **Dependency risk table:** Filterable/sortable by risk (`RED`, `ORANGE`, `GREEN`, `UNKNOWN`), showing coordinates, version, CVE count, highest severity, and suggested fix version.
   - **Upgrade roadmap:** Ordered steps with breaking-change warnings (e.g., Jakarta namespace, Spring Security DSL).
   - **Partial-data banner** (if an upstream API timed out or versions could not be resolved).
4. User clicks **Copy as Markdown** → copies a clean GFM report to clipboard with toast confirmation.
5. User can edit the pasted `pom.xml` and re-analyze without leaving the page.

---

## 3. API Endpoints

### `GET /api/v1/health`
Returns `{ "status": "ok" }` for basic liveness checks.

### `POST /api/v1/analyze`

**Request:**
```json
{
  "pomXml": "<project>...</project>"
}
```

**Response (`200 OK`):**
```json
{
  "analyzedAt": "2026-12-25T11:50:00Z",
  "partialData": false,
  "warnings": [
    "Could not resolve version for com.example:internal-lib (missing <version> and not in dependencyManagement)"
  ],
  "runtime": {
    "java": {
      "product": "java",
      "currentVersion": "11",
      "latestVersion": "25",
      "isEol": true,
      "eolDate": "2026-09-30",
      "source": "endoflife.date",
      "risk": "RED",
      "notes": "LTS line; upgrade to Java 21 or 25."
    },
    "springBoot": {
      "product": "spring-boot",
      "currentVersion": "2.7.14",
      "latestVersion": "4.1.2",
      "isEol": true,
      "eolDate": "2023-06-30",
      "source": "endoflife.date",
      "risk": "RED",
      "notes": "OSS support ended; commercial support only."
    }
  },
  "summary": {
    "totalDependencies": 12,
    "red": 3,
    "orange": 4,
    "green": 4,
    "unknown": 1,
    "totalVulnerabilities": 6
  },
  "dependencies": [
    {
      "groupId": "org.springframework.boot",
      "artifactId": "spring-boot-starter-web",
      "version": "2.7.14",
      "versionResolved": true,
      "versionSource": "BOM_MANAGED",
      "scope": "compile",
      "risk": "RED",
      "reasons": ["Spring Boot 2.7 line is EOL"],
      "isEol": true,
      "latestKnownVersion": "4.1.2",
      "fixedVersion": null,
      "vulnerabilities": []
    },
    {
      "groupId": "com.fasterxml.jackson.core",
      "artifactId": "jackson-databind",
      "version": "2.13.5",
      "versionResolved": true,
      "versionSource": "EXPLICIT",
      "scope": "compile",
      "risk": "RED",
      "reasons": ["CRITICAL CVE (CVE-2022-42003)", "Major version behind (2.x → 3.x)"],
      "isEol": null,
      "latestKnownVersion": "3.1.8",
      "fixedVersion": "2.13.4.2",
      "vulnerabilities": [
        {
          "id": "GHSA-jjjh-jjxp-wpff",
          "aliases": ["CVE-2022-42003"],
          "severity": "CRITICAL",
          "cvssScore": 9.8,
          "summary": "Deep wrapper array nesting causes DoS",
          "fixedVersion": "2.13.4.2",
          "url": "https://osv.dev/vulnerability/GHSA-jjjh-jjxp-wpff"
        }
      ]
    }
  ],
  "roadmap": [
    {
      "order": 1,
      "phase": "FRAMEWORK",
      "title": "Stage 1: Patch Spring Boot 2.7.14 → 2.7.18 (current major latest patch)",
      "fromVersion": "2.7.14",
      "toVersion": "2.7.18",
      "priority": "MEDIUM",
      "isIntermediateStep": true,
      "warnings": ["Intermediate step only (2.7.x is EOL); fix deprecations before crossing a major version."]
    },
    {
      "order": 2,
      "phase": "RUNTIME",
      "title": "Upgrade Java 11 → 21",
      "fromVersion": "11",
      "toVersion": "21",
      "priority": "HIGH",
      "isIntermediateStep": false,
      "warnings": [
        "Removed JDK modules (JAXB, Activation) require explicit dependencies.",
        "Strong encapsulation blocks illegal reflective access (--add-opens)."
      ]
    },
    {
      "order": 3,
      "phase": "FRAMEWORK",
      "title": "Stage 2: Upgrade Spring Boot 2.7.18 → 4.1.2 (supported GA, longest OSS runway)",
      "fromVersion": "2.7.18",
      "toVersion": "4.1.2",
      "priority": "HIGH",
      "isIntermediateStep": false,
      "warnings": [
        "2.x → 3.x: Migrate javax.* imports to jakarta.* across code and dependencies.",
        "2.x → 3.x: Replace removed WebSecurityConfigurerAdapter with SecurityFilterChain beans and lambda DSL.",
        "3.x → 4.x: Align with Spring Framework 7 / Jakarta EE 11 and remove deprecated 3.x properties/starters."
      ]
    }
  ]
}
```

**Error Response (`4xx` / `5xx`, RFC 9457-style JSON):**
```json
{
  "code": "INVALID_XML",
  "message": "Malformed XML at line 14, column 8: expected closing tag </dependency>.",
  "timestamp": "2026-12-25T11:50:00Z"
}
```

---

## 4. Data Model

Core backend Java records (mirrored as TypeScript interfaces in `frontend/src/types/analysis.ts`):

- `RiskLevel`: enum `RED | ORANGE | GREEN | UNKNOWN`
- `Severity`: enum `CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN`
- `VersionSource`: enum `EXPLICIT | PROPERTY | DEPENDENCY_MANAGEMENT | BOM_MANAGED | UNRESOLVED`
- `RuntimeComponent`: `product`, `currentVersion?`, `latestVersion?`, `isEol?`, `eolDate?`, `source`, `risk`, `notes?`
- `DependencyFinding`: `groupId`, `artifactId`, `version?`, `versionResolved`, `versionSource`, `scope`, `risk`, `reasons[]`, `isEol?`, `latestKnownVersion?`, `fixedVersion?`, `vulnerabilities[]`
- `Vulnerability`: `id`, `aliases[]`, `severity`, `cvssScore?`, `summary`, `fixedVersion?`, `url`
- `RoadmapStep`: `order`, `phase` (`RUNTIME | FRAMEWORK | DEPENDENCY | VERIFY`), `title`, `fromVersion?`, `toVersion?`, `priority` (`HIGH | MEDIUM | LOW`), `isIntermediateStep`, `warnings[]`
- `AnalysisSummary`: `totalDependencies`, `red`, `orange`, `green`, `unknown`, `totalVulnerabilities`
- `AnalysisReport`: `analyzedAt`, `partialData`, `warnings[]`, `runtime { java, springBoot }`, `summary`, `dependencies[]`, `roadmap[]`
- `ApiError`: `code`, `message`, `timestamp`

**POM extraction rules:**
- Java version: check `<properties>` in order: `java.version`, `maven.compiler.release`, `maven.compiler.target`, `maven.compiler.source`.
- Spring Boot version: `<parent>` (`spring-boot-starter-parent`), else `<dependencyManagement>` import (`spring-boot-dependencies`), else explicit `spring-boot-starter*` version.
- Dependency versions (in order): explicit `<version>` (`EXPLICIT`) → simple `${property}` / `${project.version}` (`PROPERTY`) → local `<dependencyManagement>` (`DEPENDENCY_MANAGEMENT`) → if artifact is a Spring Boot starter or under `org.springframework.boot` and Spring Boot version is known, inherit it (`BOM_MANAGED`, `versionResolved: true`). Otherwise mark `versionResolved: false`, `versionSource: UNRESOLVED`, `risk: UNKNOWN`, and emit a warning.
- Build OSV Package URLs as `pkg:maven/{groupId}/{artifactId}@{version}` (skip only when `versionResolved` is `false`).

---

## 5. Risk Rules

Evaluate in strict precedence order (highest risk wins):

| Risk | Condition |
| --- | --- |
| `RED` | Component is past OSS EOL (`endoflife.date`), **OR** has any CVE with `CRITICAL` severity / CVSS ≥ 9.0 |
| `ORANGE` | Major version behind (`currentMajor < latestMajor` from Maven Central or `endoflife.date`), **OR** has any CVE with `HIGH` severity / CVSS 7.0–8.9 |
| `GREEN` | Version resolved, not EOL, not a major version behind, and no `CRITICAL`/`HIGH` CVEs (may still show `MEDIUM`/`LOW` advisories) |
| `UNKNOWN` | `versionSource` is `UNRESOLVED`, **OR** Maven Central/`endoflife.date`/`OSV.dev` failed for this item and no `RED`/`ORANGE` signal was found |

**CVSS mapping (OSV):** Prefer `database_specific.severity`; else parse CVSS v3.x/v4.0 from `severity[]` (Critical ≥ 9.0, High 7.0–8.9, Medium 4.0–6.9, Low 0.1–3.9), else `UNKNOWN`. **Maven Central:** parse `<release>` from `maven-metadata.xml`; ignore snapshot/alpha/beta/RC/milestone tags when selecting the latest stable release.

**Curated `endoflife.date` mapping (MVP):** Runtime: `java`, `spring-boot`. Optional deps: `org.springframework:spring-core` → `spring-framework`, `org.springframework.security:*` → `spring-security`, `org.apache.tomcat.embed:*` → `tomcat`, `org.apache.logging.log4j:*` → `log4j`, `org.hibernate.orm:*` → `hibernate`.

**Roadmap ordering & target rules:**
- **Final Spring Boot target:** Latest supported GA line with the **longest remaining OSS support runway** (`endoflife.date`), using its **latest patch release**. **Never** recommend an EOL version as the final target.
- **Staged upgrades when crossing a major version** (instead of one direct jump): (1) patch to latest patch of current major line (`isIntermediateStep: true`), (2) upgrade Java if required (`8/11 → 17/21/25`), (3) move to target Spring Boot GA line (include `2→3` Jakarta/Spring Security lambda DSL and `3→4` Spring Framework 7/Jakarta EE 11 warnings), (4) `RED` then `ORANGE` dependencies (prefer OSV `fixedVersion`, else Maven Central latest stable; warn on major bumps like Log4j 1→2, Jackson 2→3, Hibernate 5→6), (5) verify & re-scan.

---

## 6. Error Cases & Resilience

| Scenario | HTTP | Code | Handling |
| --- | --- | --- | --- |
| Empty or whitespace `pomXml` | 400 | `EMPTY_INPUT` | Reject with validation message |
| Payload > 512 KB | 413 | `PAYLOAD_TOO_LARGE` | Reject before XML parsing |
| Malformed XML or XXE attempt | 400 | `INVALID_XML` | Hardened `DocumentBuilderFactory` (disable DTDs, external entities, XInclude); return line/column |
| Valid XML, not Maven (`<project>` missing) | 400 | `NOT_A_POM` | Prompt user to paste a Maven `pom.xml` |
| Unresolved non-Boot dependency version | 200 | — | Never fail; emit warning; set `versionSource: UNRESOLVED`, `versionResolved: false`, `risk: UNKNOWN` |
| `endoflife.date` timeout / 5xx / 429 | 200 | — | 4s timeout, 1 retry on 5xx, stale-cache fallback, `partialData: true` + warning |
| `OSV.dev` timeout / 5xx / partial detail fail | 200 | — | 6s `querybatch` / 4s `vulns/{id}` timeout; skip failed IDs, `partialData: true` + warning |
| Maven Central timeout / 404 / error | 200 | — | 3s timeout, stale-cache fallback; mark item `UNKNOWN` (unless `RED`/`ORANGE` already hit), `partialData: true` + warning |
| All upstream APIs unreachable | 502 | `UPSTREAM_UNAVAILABLE` | Return error with retry guidance |

---

## 7. Folder Structure

```text
UpgradeLens/
├── SPEC.md / README.md
├── samples/                     # legacy-boot-2.7.pom.xml, modern-boot-4.pom.xml
├── backend/
│   ├── pom.xml
│   └── src/
│       ├── main/java/dev/upgradelens/
│       │   ├── UpgradeLensApplication.java
│       │   ├── config/          # RestClient, CORS, 6h TTL cache
│       │   ├── api/             # AnalyzeController, GlobalExceptionHandler
│       │   ├── model/           # Java records (AnalysisReport, VersionSource, etc.)
│       │   ├── parser/          # SecurePomParser, PropertyResolver (incl. BOM inference)
│       │   ├── client/          # EndOfLifeClient, OsvClient, MavenCentralClient
│       │   └── service/         # AnalysisService, RiskEvaluator, RoadmapBuilder
│       └── test/java/dev/upgradelens/
└── frontend/
    ├── package.json / vite.config.ts   # Proxy /api -> localhost:8080 in dev
    └── src/
        ├── types/analysis.ts / api/analyze.ts / utils/markdownReport.ts
        ├── components/          # PomInput, RuntimeCards, RiskTable, RoadmapView, CopyMarkdownButton
        └── App.tsx
```

---

## 8. Task List (PR-Sized Steps)

1. **PR 1 — Scaffolding:** Add Spring Boot `backend/` (Java 17+), Vite React+TS `frontend/` with `/api` proxy, `GET /api/v1/health`, and `samples/*.pom.xml`.
2. **PR 2 — Secure POM parser:** `SecurePomParser` (XXE-safe DOM, `${property}` / `<dependencyManagement>` / `BOM_MANAGED` starter inference) + unit tests.
3. **PR 3 — `endoflife.date` client & cache:** `/api/v1/products/{product}` with 301 handling, 6h cache, longest-runway GA target selection + mock tests.
4. **PR 4 — `OSV.dev` batch client:** `querybatch` chunking + bounded-concurrency `GET /v1/vulns/{id}`, CVSS mapping, partial-failure handling + tests.
5. **PR 5 — Maven Central client:** `maven-metadata.xml` parser (stable release only), 3s timeout, 6h cache, `UNKNOWN` fallback on error + tests.
6. **PR 6 — Risk evaluator & roadmap builder:** `RiskEvaluator` precedence rules + staged `RoadmapBuilder` (non-EOL final target, Boot 2→3→4 warnings) + tests.
7. **PR 7 — `POST /api/v1/analyze` & error handling:** Wire `AnalysisService`, `AnalyzeController`, size/XML validation, `GlobalExceptionHandler`, CORS + integration test.
8. **PR 8 — Frontend input & runtime cards:** `PomInput` (paste, sample, loading/error) and `RuntimeCards` (EOL badges, partial-data banner).
9. **PR 9 — Frontend risk table & roadmap:** Filterable/sortable `RiskTable` (`BOM_MANAGED` badge, expandable CVEs) and staged `RoadmapView`.
10. **PR 10 — Copy as Markdown:** `utils/markdownReport.ts` (GFM formatter) + `CopyMarkdownButton` with clipboard feedback and unit test.
11. **PR 11 — Polish & README:** Responsive layout, edge-case smoke test with both samples, and run instructions in `README.md`.
