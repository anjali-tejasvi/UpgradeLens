# UpgradeLens

Stateless Maven `pom.xml` upgrade analyzer built with Spring Boot 3.x (`backend/`) and React + TypeScript + Vite (`frontend/`). See [SPEC.md](SPEC.md) for the full v1 specification.

> **Status:** PR 1 scaffolding only (`GET /api/v1/health`, 600 KB request body-size limit filter, placeholder frontend with `/api` dev proxy, and sample `pom.xml`). Analysis endpoints, external API clients, and UI features will be added in subsequent PRs.

## Prerequisites

- **Java:** 17+
- **Maven:** 3.9+
- **Node.js:** 20.19+ or 22.12+ (with `npm`)

## Project Structure

```text
UpgradeLens/
├── SPEC.md
├── README.md
├── samples/
│   └── legacy-boot-2.7.pom.xml
├── backend/
│   ├── pom.xml
│   └── src/
│       ├── main/java/dev/upgradelens/
│       │   ├── UpgradeLensApplication.java
│       │   ├── api/HealthController.java
│       │   └── config/RequestBodySizeLimitFilter.java
│       ├── main/resources/application.properties
│       └── test/java/dev/upgradelens/api/HealthControllerTest.java
└── frontend/
    ├── index.html
    ├── package.json
    ├── vite.config.ts
    └── src/
        ├── App.tsx
        ├── index.css
        ├── main.tsx
        └── vite-env.d.ts
```

## Run Locally

### Backend (port 8080)

```bash
cd backend
mvn spring-boot:run
```

Verify the health endpoint:

```bash
curl http://localhost:8080/api/v1/health
# {"status":"ok"}
```

Run backend tests:

```bash
cd backend
mvn test
```

Requests with a body larger than `614400` bytes (600 KB) are rejected before JSON deserialization with HTTP `413 Payload Too Large` and an RFC 9457 `ProblemDetail` response containing `"code": "PAYLOAD_TOO_LARGE"`.

### Frontend (port 5173)

In a separate terminal:

```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`. Requests to `/api/*` are proxied to `http://localhost:8080` via `vite.config.ts`.

Build for production:

```bash
cd frontend
npm run build
```
