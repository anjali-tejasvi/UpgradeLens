import { useEffect, useRef, useState } from 'react';
import {
  LuCircleCheck,
  LuCircleHelp,
  LuCircleX,
  LuClock,
  LuSearch,
  LuTriangleAlert,
} from 'react-icons/lu';
import { AnalyzeApiError, analyzePom } from './api/analyze.ts';
import { CopyMarkdownButton } from './components/CopyMarkdownButton.tsx';
import { FixFirstList } from './components/FixFirstList.tsx';
import { PomInput } from './components/PomInput.tsx';
import { RiskTable } from './components/RiskTable.tsx';
import { RoadmapView } from './components/RoadmapView.tsx';
import { RuntimeCards } from './components/RuntimeCards.tsx';
import type { AnalysisReport, RiskLevel, RuntimeComponent } from './types/analysis.ts';

function guidanceForErrorCode(code: string): string {
  switch (code) {
    case 'EMPTY_INPUT':
    case 'BAD_REQUEST':
    case 'INVALID_XML':
    case 'NOT_A_POM':
      return 'Check the pasted pom.xml and make sure it is valid Maven POM XML with a <project> root element.';
    case 'PAYLOAD_TOO_LARGE':
      return 'The pasted pom.xml is too large (max 512 KB UTF-8 / 600 KB request body).';
    case 'UPSTREAM_UNAVAILABLE':
      return 'Upstream vulnerability or EOL services are temporarily unavailable. Please try again shortly.';
    case 'INTERNAL_ERROR':
      return 'Something went wrong on the server while analyzing this pom.xml.';
    case 'TIMEOUT':
      return 'The request took longer than 30 seconds. Please try again shortly.';
    case 'ENDPOINT_NOT_FOUND':
      return 'The backend does not expose /api/v1/analyze. Pull the latest changes and restart the backend.';
    case 'NETWORK_ERROR':
      return 'Start the backend (cd backend && mvn spring-boot:run) and try again.';
    default:
      return 'Please check your input or backend connection and try again.';
  }
}

type Tone = 'red' | 'orange' | 'green' | 'unknown';

function overallTone(report: AnalysisReport): Tone {
  const runtimeRisks: RiskLevel[] = [
    report.runtime.java.risk,
    report.runtime.springBoot.risk,
  ];
  if (runtimeRisks.includes('RED') || report.summary.red > 0) return 'red';
  if (runtimeRisks.includes('ORANGE') || report.summary.orange > 0) return 'orange';
  if (
    report.partialData ||
    runtimeRisks.includes('UNKNOWN') ||
    report.summary.unknown > 0
  ) {
    return 'unknown';
  }
  return 'green';
}

const VERDICT_HEADLINE: Record<Tone, string> = {
  red: 'Critical upgrade risks detected',
  orange: 'Upgrade recommended soon',
  unknown: 'Partial verification — review warnings',
  green: 'No critical or high upgrade risks found',
};

function runtimeSentence(name: string, c: RuntimeComponent): string {
  if (c.currentVersion === null) {
    return `${name} version was not detected in this pom.xml.`;
  }
  const v = `${name} ${c.currentVersion}`;
  if (c.isEol === true) {
    return c.eolDate
      ? `${v} is past end-of-life (OSS support ended ${c.eolDate}).`
      : `${v} is past end-of-life.`;
  }
  if (c.risk === 'ORANGE') {
    return c.eolDate
      ? `${v} reaches end-of-life on ${c.eolDate}.`
      : `${v} reaches end-of-life within 6 months.`;
  }
  if (c.risk === 'GREEN') {
    return `${v} is currently supported.`;
  }
  return `${v} support status could not be confirmed.`;
}

function plural(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`;
}

function VerdictIcon({ tone }: { tone: Tone }) {
  if (tone === 'red') return <LuCircleX size={20} aria-hidden="true" />;
  if (tone === 'orange') return <LuTriangleAlert size={20} aria-hidden="true" />;
  if (tone === 'green') return <LuCircleCheck size={20} aria-hidden="true" />;
  return <LuCircleHelp size={20} aria-hidden="true" />;
}

function formatAnalyzedAt(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString();
}

function prefersReducedMotion(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches
  );
}

function App() {
  const [pomXml, setPomXml] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [report, setReport] = useState<AnalysisReport | null>(null);
  const [error, setError] = useState<AnalyzeApiError | null>(null);
  const resultsRef = useRef<HTMLDivElement>(null);
  const errorRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!report || !resultsRef.current) return;
    resultsRef.current.scrollIntoView({
      behavior: prefersReducedMotion() ? 'auto' : 'smooth',
      block: 'start',
    });
    resultsRef.current.focus({ preventScroll: true });
  }, [report]);

  useEffect(() => {
    if (!error || !errorRef.current) return;
    errorRef.current.scrollIntoView({
      behavior: prefersReducedMotion() ? 'auto' : 'smooth',
      block: 'center',
    });
  }, [error]);

  async function handleAnalyze() {
    setIsLoading(true);
    setError(null);
    try {
      const result = await analyzePom(pomXml);
      setReport(result);
    } catch (err) {
      if (err instanceof AnalyzeApiError) {
        setError(err);
      } else {
        setError(
          new AnalyzeApiError(
            'INTERNAL_ERROR',
            'An unexpected error occurred while analyzing the pom.xml.',
            500,
          ),
        );
      }
    } finally {
      setIsLoading(false);
    }
  }

  const showPartialBanner =
    report !== null && (report.partialData || report.warnings.length > 0);
  const tone = report ? overallTone(report) : 'unknown';

  return (
    <div className="page">
      <a className="skip-link" href="#pom-xml-input">
        Skip to pom.xml input
      </a>

      <header className="topbar">
        <div className="topbar-inner">
          <div className="brand">
            <span className="brand-mark" aria-hidden="true">
              <LuSearch size={15} />
            </span>
            <span className="brand-name">UpgradeLens</span>
            <span className="brand-meta">Maven POM Analyzer</span>
          </div>
          <div className="topbar-meta">
            <span>Stateless</span>
            <span aria-hidden="true">·</span>
            <span>endoflife.date &amp; OSV.dev</span>
          </div>
        </div>
      </header>

      <main className="app-shell">
        <section className="page-intro" aria-labelledby="page-title">
          <h1 id="page-title" className="page-title">
            Analyze a Maven <code>pom.xml</code>
          </h1>
          <p className="page-subtitle">
            Paste a Maven <code>pom.xml</code> to see Java/Spring Boot end-of-life status,
            dependency CVEs, and a staged upgrade roadmap.
          </p>
        </section>

        <PomInput
          pomXml={pomXml}
          isLoading={isLoading}
          onChange={setPomXml}
          onSubmit={handleAnalyze}
        />

        {error ? (
          <div className="alert alert-error" role="alert" ref={errorRef}>
            <span className="alert-icon">
              <LuCircleX size={18} aria-hidden="true" />
            </span>
            <div className="alert-body">
              <div className="alert-header">
                <strong>Analysis failed</strong>
                <span className="badge badge-code">{error.code}</span>
              </div>
              <p className="alert-detail">{error.detail}</p>
              <p className="alert-guidance">{guidanceForErrorCode(error.code)}</p>
            </div>
          </div>
        ) : null}

        {isLoading ? (
          <div className="card loading-card" role="status" aria-live="polite">
            <span className="spinner spinner-lg" aria-hidden="true" />
            <div>
              <p className="loading-title">Analyzing pom.xml…</p>
              <p className="loading-note">
                <LuClock size={14} aria-hidden="true" />
                Checking Java &amp; Spring Boot end-of-life dates and querying OSV.dev for known CVEs.
              </p>
            </div>
          </div>
        ) : null}

        {report ? (
          <div
            className="results"
            ref={resultsRef}
            tabIndex={-1}
            aria-label="Analysis results"
          >
            <section
              className={`card verdict verdict-${tone}`}
              aria-labelledby="verdict-heading"
            >
              <div className="verdict-main">
                <span className="verdict-icon">
                  <VerdictIcon tone={tone} />
                </span>
                <div>
                  <h2 id="verdict-heading" className="verdict-title">
                    {VERDICT_HEADLINE[tone]}
                  </h2>
                  <ul className="verdict-points">
                    <li>{runtimeSentence('Spring Boot', report.runtime.springBoot)}</li>
                    <li>{runtimeSentence('Java', report.runtime.java)}</li>
                    <li>
                      {plural(report.summary.totalDependencies, 'dependency', 'dependencies')}{' '}
                      checked: {report.summary.red} critical, {report.summary.orange} warning,{' '}
                      {plural(report.summary.totalVulnerabilities, 'vulnerability', 'vulnerabilities')}.
                    </li>
                    {report.roadmap.length > 0 ? (
                      <li>
                        {plural(report.roadmap.length, 'upgrade step', 'upgrade steps')} recommended.
                      </li>
                    ) : null}
                  </ul>
                </div>
              </div>
              <div className="verdict-side">
                <CopyMarkdownButton report={report} />
                <span className="analyzed-at">
                  Analyzed {formatAnalyzedAt(report.analyzedAt)}
                </span>
              </div>
            </section>

            {showPartialBanner ? (
              <div className="alert alert-warning" role="status">
                <span className="alert-icon">
                  <LuTriangleAlert size={18} aria-hidden="true" />
                </span>
                <div className="alert-body">
                  <div className="alert-header">
                    <strong>Partial data</strong>
                    <span className="badge badge-code">WARNINGS</span>
                  </div>
                  <p className="alert-detail">
                    Some checks could not be completed or were capped. Review the warnings
                    below before making upgrade decisions:
                  </p>
                  {report.warnings.length > 0 ? (
                    <ul className="warning-list">
                      {report.warnings.map((warning, idx) => (
                        <li key={idx}>{warning}</li>
                      ))}
                    </ul>
                  ) : null}
                </div>
              </div>
            ) : null}

            <section aria-labelledby="summary-heading" className="results-section">
              <h2 id="summary-heading" className="sr-only">
                Summary
              </h2>
              <div className="summary-grid">
                <SummaryStat label="Dependencies" value={report.summary.totalDependencies} />
                <SummaryStat label="RED" hint="Critical" value={report.summary.red} tone="red" />
                <SummaryStat label="ORANGE" hint="Warning" value={report.summary.orange} tone="orange" />
                <SummaryStat label="GREEN" hint="Healthy" value={report.summary.green} tone="green" />
                <SummaryStat label="UNKNOWN" hint="Unverified" value={report.summary.unknown} tone="unknown" />
                <SummaryStat
                  label="Vulnerabilities"
                  value={report.summary.totalVulnerabilities}
                  tone={report.summary.totalVulnerabilities > 0 ? 'red' : undefined}
                />
              </div>
            </section>

            <RuntimeCards runtime={report.runtime} />
            <RoadmapView roadmap={report.roadmap} report={report} />
            <FixFirstList items={report.fixFirst} />
            <RiskTable dependencies={report.dependencies} />
          </div>
        ) : null}
      </main>

      <footer className="footer">
        <div className="footer-inner">
          <span>
            Sources:{' '}
            <a href="https://endoflife.date" target="_blank" rel="noopener noreferrer">
              endoflife.date
            </a>{' '}
            &amp;{' '}
            <a href="https://osv.dev" target="_blank" rel="noopener noreferrer">
              OSV.dev
            </a>
          </span>
          <span>Stateless analysis — no login, no database.</span>
        </div>
      </footer>
    </div>
  );
}

function SummaryStat({
  label,
  value,
  hint,
  tone,
}: {
  label: string;
  value: number;
  hint?: string;
  tone?: Tone;
}) {
  return (
    <div className={`summary-stat ${tone ? `summary-stat-${tone}` : ''}`}>
      <span className="summary-stat-value">{value}</span>
      <span className="summary-stat-label">
        {label}
        {hint ? <span className="summary-stat-hint"> · {hint}</span> : null}
      </span>
    </div>
  );
}

export default App;
