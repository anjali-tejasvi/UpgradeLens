# UpgradeLens

UpgradeLens is a stateless Maven `pom.xml` upgrade analyzer. Paste a `pom.xml` into the web app, click **Analyze**, and get Java and Spring Boot end-of-life (EOL) status, known dependency vulnerabilities, per-dependency risk scores, a staged upgrade roadmap (up to 3 steps), and a one-click **Copy as Markdown** report.

> **Status:** v1 complete. See [SPEC.md](SPEC.md) for the full specification.

## Features

- **Java & Spring Boot EOL status:** Detects Java and Spring Boot versions from `pom.xml` and checks OSS support status via `endoflife.date` v1.
- **Dependency CVE lookup:** Queries `OSV.dev` (`querybatch` + `vulns/{id}`) for declared dependencies, including `test` and `optional` scopes.
- **Latest stable versions:** Queries Maven Central `maven-metadata.xml` to display each dependency's latest stable version and flags dependencies that are a major version behind.
- **What to fix first:** Highlights up to 5 top-priority dependencies (`RED`, then major-version-behind, then `ORANGE`) in the UI and Markdown report.
- **Deterministic risk classification:** Evaluates runtime components and dependencies using strict `RED -> ORANGE -> GREEN -> UNKNOWN` precedence with human-readable reasons and non-downgrade `fixedVersion` selection.
- **Staged upgrade roadmap:** Generates up to 3 ordered steps without direct cross-major Spring Boot jumps (for example, `2.7.14 -> 3.x -> 4.x`) and includes breaking-change migration warnings.
- **Partial-data transparency:** Displays a warning banner whenever any upstream lookup fails, times out, hits a cap, or a dependency version cannot be resolved.
- **Copy as Markdown:** Exports the full report as GitHub-Flavored Markdown (with a manual copy fallback if clipboard access is unavailable).
- **Built-in sample:** Includes a **Load sample** button wired to [`samples/legacy-boot-2.7.pom.xml`](samples/legacy-boot-2.7.pom.xml).

## Stack & Architecture

- **Backend:** Spring Boot 3.5 (`backend/`, Java 17+)
- **Frontend:** React 19 + TypeScript + Vite + plain CSS (`frontend/`)
- **Stateless:** No database, no authentication, no server-side persistence of pasted POMs.
- **External data sources:** `endoflife.date` v1 (`eclipse-temurin` and `spring-boot`) and `OSV.dev` (`POST /v1/querybatch`, `GET /v1/vulns/{id}`).
- **Dev proxy:** Vite proxies `/api/*` requests to `http://localhost:8080`.

## Prerequisites

- **Java:** 17+
- **Maven:** 3.9+
- **Node.js:** 20.19+ or 22.12+ (with `npm`)

## Run Locally

### 1. Start the Backend (port `8080`)

```bash
cd backend
mvn spring-boot:run
```

Verify health:

```bash
curl http://localhost:8080/api/v1/health
# {"status":"ok"}
```

### 2. Start the Frontend (port `5173`)

In a separate terminal:

```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`, click **Load sample** (or paste your own `pom.xml`), and click **Analyze**.

## API

### `GET /api/v1/health`

Returns `200 OK` with `{"status":"ok"}`.

### `POST /api/v1/analyze`

**Request:**

```json
{
  "pomXml": "<project>...</project>"
}
```

**Response (`200 OK`):**

Returns an `AnalysisReport` JSON object containing:
- `analyzedAt` — UTC timestamp
- `partialData` — `true` if any cap, timeout, upstream error, or unresolved dependency occurred
- `warnings` — list of human-readable warning strings
- `runtime` — `{ java, springBoot }` (`RuntimeComponent` objects, always non-null; `UNKNOWN` if undetected)
- `summary` — `{ totalDependencies, red, orange, green, unknown, totalVulnerabilities }` (counts `dependencies[]` only)
- `dependencies` — server-sorted (`RED -> ORANGE -> GREEN -> UNKNOWN`, then `groupId:artifactId`) `DependencyFinding[]`
- `roadmap` — up to 3 `RoadmapStep[]` items

**Error Responses (RFC 9457 `ProblemDetail` with `code`):**

| HTTP | `code` | Meaning |
| --- | --- | --- |
| `400` | `EMPTY_INPUT` | Missing or whitespace-only `pomXml` |
| `400` | `BAD_REQUEST` | Malformed JSON or unsupported content type |
| `400` | `INVALID_XML` | Malformed XML or rejected DOCTYPE/XXE attempt (includes line/column) |
| `400` | `NOT_A_POM` | Valid XML missing `<project>` root element |
| `413` | `PAYLOAD_TOO_LARGE` | HTTP body > 600 KB or UTF-8 `pomXml` > 512 KB |
| `502` | `UPSTREAM_UNAVAILABLE` | Every attempted upstream failed with no usable cache |
| `500` | `INTERNAL_ERROR` | Unexpected server error (no stack trace in response) |

## Security & Limits

- **Hardened XML parsing:** `HardenedXmlParser` disables DOCTYPE declarations, external entities, DTD loading, and XInclude.
- **Coordinate validation:** Rejects invalid `groupId`/`artifactId`, path traversal (`..`, `/`, `\`), whitespace, unresolved `${...}` placeholders, and version ranges from external lookups.
- **Input size limits:** 600 KB HTTP request body filter (before JSON deserialization) plus a 512 KB UTF-8 byte-length check on `pomXml`.
- **Bounded external calls:** Max 100 dependencies per `querybatch`, max 50 unique `vulns/{id}` fetches, max 6 concurrent detail requests, and a shared 12-second overall request deadline.
- **Caching:** 6-hour in-memory TTL cache for `endoflife.date` and bounded 500-entry / 6-hour LRU+TTL cache for `OSV.dev`.
- **v1 scope notes:** `cvssScore` is `null` in v1 (severity comes from `database_specific.severity` only), `dependencies[]` are rendered in server order with no client sorting/filtering, and `partialData: true` is returned with warnings whenever results are incomplete.

## Project Structure

```text
UpgradeLens/
├── .github/workflows/ci.yml
├── SPEC.md
├── README.md
├── samples/
│   └── legacy-boot-2.7.pom.xml
├── backend/
│   ├── pom.xml
│   └── src/
│       ├── main/java/dev/upgradelens/
│       │   ├── api/         # HealthController, AnalyzeController, GlobalExceptionHandler
│       │   ├── client/      # EndOfLifeClient, OsvClient, BoundedTtlCache
│       │   ├── config/      # RequestBodySizeLimitFilter, RestClient & properties config
│       │   ├── model/       # AnalysisReport, DependencyFinding, RoadmapStep, enums
│       │   ├── parser/      # HardenedXmlParser, PomExtractor, PropertyResolver
│       │   └── service/     # AnalysisService, RiskEvaluator, RoadmapBuilder, FixedVersionSelector
│       └── test/java/dev/upgradelens/
└── frontend/
    ├── package.json
    ├── vite.config.ts
    └── src/
        ├── api/analyze.ts
        ├── components/      # PomInput, RuntimeCards, RiskTable, RoadmapView, CopyMarkdownButton
        ├── types/analysis.ts
        ├── utils/markdownReport.ts
        ├── App.tsx
        └── styles.css
```

## Tests & Build

```bash
# Backend unit & integration tests (stubbed upstreams, no live network)
cd backend
mvn test

# Frontend typecheck & production build
cd frontend
npm run build
```

## Deferred to v2

- Curated `endoflife.date` library mappings (`spring-framework`, `spring-security`, `tomcat`, `log4j`, `hibernate`)
- CVSS v3.x/v4.0 vector parsing and numeric `cvssScore`
- Full OSV `querybatch` pagination (`next_page_token` looping)
- Multiple sample POMs, frontend filter/sort controls, and expandable CVE detail drawers
- Maven `<profiles>`, `<build><plugins>`, multi-module/remote parent POM resolution, and Gradle support
