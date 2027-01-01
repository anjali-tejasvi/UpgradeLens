# UpgradeLens — v1 Specification (Weekend MVP)

## 1. Goal & Scope

UpgradeLens is a stateless weekend MVP web app. Users paste a Maven `pom.xml` and get Java/Spring Boot EOL status, dependency vulnerabilities, per-dependency risk scores, a staged upgrade roadmap (≤3 steps), and a copyable Markdown report.

**Stack:** React + TypeScript + Vite (`frontend/`), Spring Boot 3.x + Java 17+ (`backend/`), no database, no login.

**External APIs (free, no key):**
- `endoflife.date` v1: `GET https://endoflife.date/api/v1/products/{product}` — **Java (`eclipse-temurin`, not a generic `"java"` product) and Spring Boot (`spring-boot`) only** in v1 (follows `301`; 404 body is HTML; 6h in-memory cache).
- `OSV.dev`: `POST https://api.osv.dev/v1/querybatch` + `GET https://api.osv.dev/v1/vulns/{id}` — known vulnerabilities for Maven dependencies.

---

## 2. User Flow

1. User pastes a `pom.xml` (or clicks **Load sample** to load `samples/legacy-boot-2.7.pom.xml`).
2. User clicks **Analyze** → frontend sends `POST /api/v1/analyze`.
3. App displays:
   - **Runtime cards:** Java & Spring Boot detected versions, EOL status, support end date, latest release.
   - **Dependency risk table:** Static table ordered server-side (`RED → ORANGE → GREEN → UNKNOWN`, then `groupId:artifactId`) with version source badge, inline CVE links, and `fixedVersion`.
   - **Upgrade roadmap:** Max 3 ordered steps with breaking-change warnings.
   - **Partial-data banner** whenever `partialData` is `true` or `warnings` is non-empty.
4. User clicks **Copy as Markdown** → copies a GFM report to the clipboard.

---

## 3. API Endpoints

### `GET /api/v1/health`
Returns `200 OK` with `{ "status": "ok" }`.

### `POST /api/v1/analyze`

**Request:** `{ "pomXml": "<project>...</project>" }`

**Response (`200 OK`):**
```json
{
  "analyzedAt": "2026-12-25T12:25:00Z",
  "partialData": false,
  "warnings": [],
  "runtime": {
    "java": {
      "product": "eclipse-temurin",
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
    "totalDependencies": 2,
    "red": 0,
    "orange": 1,
    "green": 1,
    "unknown": 0,
    "totalVulnerabilities": 1
  },
  "dependencies": [
    {
      "groupId": "com.fasterxml.jackson.core",
      "artifactId": "jackson-databind",
      "version": "2.13.3",
      "versionResolved": true,
      "versionSource": "EXPLICIT",
      "scope": "compile",
      "optional": false,
      "risk": "ORANGE",
      "reasons": ["HIGH CVE (CVE-2022-42003)"],
      "fixedVersion": "2.13.4.2",
      "fixNote": null,
      "vulnerabilities": [
        {
          "id": "GHSA-jjjh-jjxp-wpff",
          "aliases": ["CVE-2022-42003"],
          "severity": "HIGH",
          "cvssScore": null,
          "summary": "Deep wrapper array nesting causes DoS",
          "fixedVersion": "2.13.4.2",
          "url": "https://osv.dev/vulnerability/GHSA-jjjh-jjxp-wpff"
        }
      ]
    },
    {
      "groupId": "org.springframework.boot",
      "artifactId": "spring-boot-starter-web",
      "version": "2.7.14",
      "versionResolved": true,
      "versionSource": "BOM_MANAGED",
      "scope": "compile",
      "optional": false,
      "risk": "GREEN",
      "reasons": ["No CRITICAL/HIGH CVEs reported for starter artifact"],
      "fixedVersion": null,
      "fixNote": null,
      "vulnerabilities": []
    }
  ],
  "roadmap": [
    {
      "order": 1,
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
      "order": 2,
      "phase": "FRAMEWORK",
      "title": "Stage 1: Spring Boot 2.7.14 → 3.5.x (intermediate major step)",
      "fromVersion": "2.7.14",
      "toVersion": "3.5.x",
      "priority": "HIGH",
      "isIntermediateStep": true,
      "warnings": [
        "Migrate javax.* imports to jakarta.* across code and dependencies.",
        "Replace WebSecurityConfigurerAdapter with SecurityFilterChain beans and lambda DSL."
      ]
    },
    {
      "order": 3,
      "phase": "FRAMEWORK",
      "title": "Stage 2: Spring Boot 3.5.x → 4.1.2 (supported GA target)",
      "fromVersion": "3.5.x",
      "toVersion": "4.1.2",
      "priority": "HIGH",
      "isIntermediateStep": false,
      "warnings": [
        "Align with Spring Framework 7 / Jakarta EE 11 and remove deprecated 3.x properties/starters."
      ]
    }
  ]
}
```

**Contract rules:**
- `runtime.java` and `runtime.springBoot` are **always non-null** objects. If not detected in `pom.xml`, set `currentVersion: null`, `isEol: null`, `eolDate: null`, `risk: "UNKNOWN"`.
- `summary` counts **`dependencies[]` only** (`runtime` cards are **excluded** from `totalDependencies` and risk buckets). `totalVulnerabilities` is the sum of `vulnerabilities.length` across all items in `dependencies[]`.
- Error responses use **RFC 9457 `ProblemDetail`** with an extension `code` property:
```json
{
  "type": "about:blank",
  "title": "Invalid XML",
  "status": 400,
  "detail": "Malformed XML at line 14, column 8: expected closing tag </dependency>.",
  "instance": "/api/v1/analyze",
  "code": "INVALID_XML"
}
```

---

## 4. Data Model

Java records in `backend` mirrored as TypeScript interfaces in `frontend/src/types/analysis.ts`:
- `RiskLevel`: `RED | ORANGE | GREEN | UNKNOWN`
- `Severity`: `CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN`
- `VersionSource`: `EXPLICIT | PROPERTY | DEPENDENCY_MANAGEMENT | BOM_MANAGED | UNRESOLVED`
- `RuntimeComponent`: `product`, `currentVersion?`, `latestVersion?`, `isEol?`, `eolDate?`, `source`, `risk`, `notes?`
- `DependencyFinding`: `groupId`, `artifactId`, `version?`, `versionResolved`, `versionSource`, `scope`, `optional`, `risk`, `reasons[]`, `fixedVersion?`, `fixNote?`, `vulnerabilities[]`, `latestStableVersion?`, `majorVersionBehind`
- `Vulnerability`: `id`, `aliases[]`, `severity`, `cvssScore` (`null` in v1), `summary`, `fixedVersion?`, `url`
- `RoadmapStep`: `order`, `phase` (`RUNTIME | FRAMEWORK | DEPENDENCY | VERIFY`), `title`, `fromVersion?`, `toVersion?`, `priority` (`HIGH | MEDIUM | LOW`), `isIntermediateStep`, `warnings[]`
- `FixFirstItem`: `dependency`, `currentVersion?`, `latestStableVersion?`, `risk`, `reason` (up to 5 items ordered `RED`, then `majorVersionBehind=true`, then `ORANGE`; excludes `GREEN`/`UNKNOWN`)
- `AnalysisSummary`: `totalDependencies`, `red`, `orange`, `green`, `unknown`, `totalVulnerabilities`
- `AnalysisReport`: `analyzedAt`, `partialData`, `warnings[]`, `runtime { java, springBoot }`, `summary`, `dependencies[]`, `roadmap[]`, `fixFirst[]`

---

## 5. Security, POM Parsing & External Lookup Rules

### Mandatory Security Controls
- **Single shared `HardenedXmlParser`:** `FEATURE_SECURE_PROCESSING=true`, `disallow-doctype-decl=true`, `external-general-entities=false`, `external-parameter-entities=false`, `load-external-dtd=false`, `setXIncludeAware(false)`, `setExpandEntityReferences(false)`, `ACCESS_EXTERNAL_DTD=""`, `ACCESS_EXTERNAL_SCHEMA=""`.
- **Input size limits:** Enforce an HTTP request body-size cap (600 KB) via servlet/filter config **before** JSON deserialization, **plus** a UTF-8 byte-length check on `pomXml` (`≤ 512 KB`).
- **Coordinate & version validation:** Validate `groupId` and `artifactId` with `^[A-Za-z0-9._-]+$`; reject `..`, `/`, `\`, whitespace, unresolved `${...}`, and version ranges (`[`, `]`, `(`, `)`, `,`). Invalid items skip external lookup with a warning and `risk: UNKNOWN`.

### POM Parsing Rules
- **Direct XML paths only:** `/project/dependencies/dependency`, `/project/dependencyManagement/dependencies/dependency`, `/project/properties/*`, `/project/parent/*`. Skip `<profiles>` and `<build><plugins>`.
- **Java version normalization:** Check `java.version`, `maven.compiler.release`, `maven.compiler.target`, `maven.compiler.source`. Normalize `1.8` → `8`, `1.7` → `7`, `17.0.2` → `17`, `21.0.5+1` → `21`.
- **Property interpolation:** Resolve `${...}` against `<properties>`, `${project.version}`, and `${project.parent.version}` with **cycle detection** and **max depth 5**.
- **Version resolution order:** `EXPLICIT` → `PROPERTY` → `DEPENDENCY_MANAGEMENT` → if artifact is a Spring Boot starter (`spring-boot-starter*`) or under `org.springframework.boot` and Boot version is known, inherit it (`BOM_MANAGED`, `versionResolved: true`). Else `UNRESOLVED` (`versionResolved: false`, `risk: UNKNOWN`, warning).
- **Duplicate coordinates (`groupId:artifactId`):** Keep the last declaration in document order and emit a duplicate-coordinate warning.
- **`test` and `optional` scopes:** Included in results and queried against OSV; display `scope` and `optional` flags honestly.

### Bounded OSV Fan-Out & Severity
- Cap at **100** resolved dependencies queried per request and **50** unique vuln-detail fetches (`GET /v1/vulns/{id}`) per request, with **max 6 concurrent** calls.
- Deduplicate vuln IDs before fetching; cache vuln details in a **bounded in-memory cache** (max 500 entries, 6h TTL, LRU eviction).
- Enforce an overall **12-second request deadline** across all upstream calls (4s `endoflife.date`, 5s `querybatch`, 3s per `vulns/{id}`).
- `querybatch` pagination: single batch (≤100 queries, under OSV's 1,000 limit); if any entry includes `next_page_token`, do not paginate further in v1 — set `partialData: true` and emit a truncation warning.
- Whenever any cap, pagination limit, deadline, or upstream error triggers, set `partialData: true` with a warning.
- **Severity mapping (v1):** Use `database_specific.severity` **only** (case-insensitive). Map `MODERATE` → `MEDIUM`; keep `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`; else `UNKNOWN`. Do **not** parse CVSS vectors (`cvssScore` is `null`).

### `fixedVersion` Selection (Never a Downgrade)
- Match Maven packages in OSV `affected[]` using either the exact versioned purl (`pkg:maven/{groupId}/{artifactId}@{version}`), the unversioned purl (`pkg:maven/{groupId}/{artifactId}`), or exact `ecosystem: "Maven"` plus `name: "{groupId}:{artifactId}"` when no `purl` is present (never match a different artifact or a different `@version`).
- Extract candidate fixed versions and keep only **stable** versions strictly greater than `currentVersion` using Maven version comparison (`ComparableVersion`).
- **Flavour preference:** When `currentVersion` has a flavour suffix (e.g., `-jre` or `-android`), prefer higher stable candidates with the same suffix. If no same-flavour candidate exists, fall back to all higher stable candidates instead of returning nothing.
- **Per CVE:** within the chosen candidate pool, prefer lowest valid fix in the **same major line**; else lowest higher valid fix.
- **Across multiple CVEs on one dependency:** take the **maximum** of the per-CVE chosen fixes. If **any** CVE lacks a valid higher stable fix, set dependency `fixedVersion: null` with a `fixNote` explaining at least one advisory has no higher stable fix.

---

## 6. Risk & Roadmap Rules

| Risk | Condition (strict precedence, highest wins) |
| --- | --- |
| `RED` | Past OSS EOL (`endoflife.date`) **OR** any `CRITICAL` CVE |
| `ORANGE` | Any `HIGH` CVE **OR** OSS EOL within 6 months (`eolDate <= today + 6 months`) |
| `GREEN` | Version resolved, not EOL (and >6 months runway), and no `CRITICAL`/`HIGH` CVEs |
| `UNKNOWN` | `UNRESOLVED` version, invalid coordinates, **OR** failed/truncated lookup with no `RED`/`ORANGE` signal |

**Note:** In v1, EOL status applies to **Java (`eclipse-temurin`) and Spring Boot (`spring-boot`) runtime components only**; dependency risk is driven by OSV vulnerabilities (plus `UNRESOLVED`/lookup failures).

**Roadmap (maximum 3 steps, never one direct jump across majors):**
- Target **latest supported GA Spring Boot line with longest remaining OSS runway** (latest patch). **Never** recommend an EOL version as the final target.
- Label Spring Boot upgrade steps by comparing major, minor, and patch version parts: same major and minor with higher patch → **patch upgrade**; same major with higher minor → **minor upgrade**; higher major → **major upgrade**.
- Stage major crossings step by step (e.g., `2.7 → 3.x → 4.x`):
  1. Java upgrade first if required by the next Boot major (e.g., `11 → 21`).
  2. Intermediate Boot major step (`isIntermediateStep: true`, e.g., `2.7.14 → 3.5.x` with `javax.*` → `jakarta.*` and Spring Security lambda DSL warnings).
  3. Final supported GA Boot target (e.g., `3.5.x → 4.1.2` with Spring Framework 7 / Jakarta EE 11 warnings).
- If fewer than 3 steps are used, optionally add a `DEPENDENCY` step summarizing `RED`/`ORANGE` upgrades.

---

## 7. Error Cases (RFC 9457 `ProblemDetail`)

| Scenario | HTTP | `code` | Handling |
| --- | --- | --- | --- |
| Empty/whitespace `pomXml` or bad JSON | 400 | `EMPTY_INPUT` / `BAD_REQUEST` | Reject with validation detail |
| Malformed XML or XXE attempt | 400 | `INVALID_XML` | Rejected by `HardenedXmlParser`; include line/column |
| Valid XML, missing `<project>` root | 400 | `NOT_A_POM` | Prompt user to paste a Maven `pom.xml` |
| HTTP body > 600 KB or UTF-8 `pomXml` > 512 KB | 413 | `PAYLOAD_TOO_LARGE` | Reject before parsing |
| Unexpected internal error | 500 | `INTERNAL_ERROR` | Safe generic message (no stack trace) |
| **Every** attempted upstream failed, no usable cache | 502 | `UPSTREAM_UNAVAILABLE` | Return retry guidance |
| Partial failure / timeout / cap hit / unresolved dep | 200 | — | Set `partialData: true` + descriptive `warnings[]` |

---

## 8. Folder Structure

```text
UpgradeLens/
├── SPEC.md / README.md
├── samples/legacy-boot-2.7.pom.xml
├── backend/src/main/java/dev/upgradelens/
│   ├── UpgradeLensApplication.java
│   ├── config/          # RestClient, CORS, body-size filter, bounded caches
│   ├── api/             # AnalyzeController, GlobalExceptionHandler (ProblemDetail)
│   ├── model/           # Java records (AnalysisReport, VersionSource, etc.)
│   ├── parser/          # HardenedXmlParser, PomExtractor, PropertyResolver
│   ├── client/          # EndOfLifeClient, OsvClient
│   └── service/         # AnalysisService, FixedVersionSelector, RiskEvaluator, RoadmapBuilder
└── frontend/src/
    ├── types/analysis.ts
    ├── api/analyze.ts
    ├── utils/markdownReport.ts
    ├── components/      # PomInput, RuntimeCards, RiskTable, RoadmapView, CopyMarkdownButton
    └── App.tsx
```

---

## 9. Weekend v1 Task List (PR-Sized)

1. **PR 1 — Scaffolding:** Spring Boot `backend/` (Java 17+, body-size limit filter, `/api/v1/health`), Vite React+TS `frontend/` (`/api` proxy), and `samples/legacy-boot-2.7.pom.xml`.
2. **PR 2 — `HardenedXmlParser` & POM extractor:** XXE-safe parser, direct XML paths, Java normalization, cycle-safe property resolution, duplicate/coordinate validation, `BOM_MANAGED` inference + unit tests.
3. **PR 3 — `EndOfLifeClient`:** `endoflife.date` v1 for `java` & `spring-boot`, 301 handling, 6h cache, longest-runway GA target selection + mock tests.
4. **PR 4 — `OsvClient` & `FixedVersionSelector`:** `querybatch` + bounded-cache/concurrency `vulns/{id}`, `database_specific.severity` mapping (`MODERATE → MEDIUM`), exact-purl non-downgrade fix selection, caps & 12s deadline + tests.
5. **PR 5 — `RiskEvaluator`, `RoadmapBuilder` & `POST /api/v1/analyze`:** Precedence rules, ≤3-step staged roadmap, `summary` counting, RFC 9457 `ProblemDetail` handler (400/413/500/502) + integration test.
6. **PR 6 — Frontend MVP:** `PomInput`, `RuntimeCards`, static `RiskTable` (inline CVE links, `versionSource` badge), `RoadmapView`, partial-data banner.
7. **PR 7 — Copy as Markdown & README:** `markdownReport.ts` + `CopyMarkdownButton`, end-to-end sample smoke test, and `README.md`.

---

## 10. Phase 2 Plan (Priority Order)

1. **PR 8 — Live-testing quick wins (done):** Java EOL lookup via `eclipse-temurin` on `endoflife.date`, `FixedVersionSelector` flavour suffix matching (e.g., `-jre` vs `-android`) with fallback, and accurate patch/minor/major Spring Boot roadmap wording.
2. **PR 9 — Maven Central latest-version lookup (done; wired into API and UI):** `MavenCentralClient` queries Maven Central `maven-metadata.xml` with hardened XML parsing, bounded response size, stable-version filtering, and 6h in-memory TTL caching; wired into `AnalysisService` within the shared 12-second deadline to populate `latestStableVersion` and `majorVersionBehind` in `POST /api/v1/analyze`, the dependency table `Latest` column, and Markdown exports (without changing risk rules).
3. **External BOM resolution:** Resolve versions managed by imported BOMs (such as `spring-cloud-dependencies`) rather than leaving them `UNRESOLVED`.
4. **Versions-behind API fields:** Expose latest version and major/minor/patch versions-behind metadata on dependency findings.
5. **Frontend UX enhancements:** Dependency filter, search, and sorting controls, `pom.xml` file upload, multiple sample POMs, and inline acronym tooltips.
6. **Real CVSS score & OSV pagination:** Parse CVSS v3.x/v4.0 vectors into numeric `cvssScore` and loop through OSV `querybatch` `next_page_token` pages.
7. **Library-level EOL:** Curated `endoflife.date` mappings for major Java libraries (`spring-framework`, `spring-security`, `tomcat`, `log4j`, `hibernate`).

## 11. Phase 3 / Later

- Gradle build file support (`build.gradle` / `build.gradle.kts`).
- Multi-module and remote parent POM resolution.
- Maven `<profiles>` and `<build><plugins>` analysis.
- Transitive-dependency resolution.
- User accounts and saved analysis history.

## 12. Deployment (Separate Later Item)

- Production hosting / containerization and public deployment remain deferred as a separate item after Phase 2 feature work.
