import { useState } from 'react';
import { AnalyzeApiError, analyzePom } from './api/analyze.ts';
import { CopyMarkdownButton } from './components/CopyMarkdownButton.tsx';
import { PomInput } from './components/PomInput.tsx';
import { RiskTable } from './components/RiskTable.tsx';
import { RoadmapView } from './components/RoadmapView.tsx';
import { RuntimeCards } from './components/RuntimeCards.tsx';
import type { AnalysisReport } from './types/analysis.ts';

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
    default:
      return 'Please check your input or backend connection and try again.';
  }
}

function App() {
  const [pomXml, setPomXml] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [report, setReport] = useState<AnalysisReport | null>(null);
  const [error, setError] = useState<AnalyzeApiError | null>(null);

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

  return (
    <main className="app-shell">
      <header className="app-header">
        <h1 className="app-title">UpgradeLens</h1>
        <p className="app-subtitle">
          Paste a Maven <code>pom.xml</code> to see Java/Spring Boot
          end-of-life status, dependency CVEs, and a staged upgrade roadmap.
        </p>
      </header>

      <PomInput
        pomXml={pomXml}
        isLoading={isLoading}
        onChange={setPomXml}
        onSubmit={handleAnalyze}
      />

      {error ? (
        <div className="alert alert-error" role="alert">
          <div className="alert-header">
            <strong>Analysis failed</strong>
            <span className="badge badge-risk-red">{error.code}</span>
          </div>
          <p className="alert-detail">{error.detail}</p>
          <p className="alert-guidance">{guidanceForErrorCode(error.code)}</p>
        </div>
      ) : null}

      {report ? (
        <>
          {showPartialBanner ? (
            <div className="alert alert-warning" role="status">
              <div className="alert-header">
                <strong>Partial data</strong>
                <span className="badge badge-sev-medium">WARNINGS</span>
              </div>
              <p className="alert-detail">
                Some checks could not be completed or were capped. Review the
                warnings below before making upgrade decisions:
              </p>
              {report.warnings.length > 0 ? (
                <ul className="warning-list">
                  {report.warnings.map((warning, idx) => (
                    <li key={idx}>{warning}</li>
                  ))}
                </ul>
              ) : null}
            </div>
          ) : null}

          <section aria-labelledby="summary-heading">
            <div className="results-toolbar">
              <h2 id="summary-heading" className="section-title">
                Summary
              </h2>
              <CopyMarkdownButton report={report} />
            </div>
            <div className="summary-grid">
              <div className="summary-stat">
                <span className="summary-stat-label">Dependencies</span>
                <span className="summary-stat-value">
                  {report.summary.totalDependencies}
                </span>
              </div>
              <div className="summary-stat">
                <span className="summary-stat-label">RED</span>
                <span className="summary-stat-value">{report.summary.red}</span>
              </div>
              <div className="summary-stat">
                <span className="summary-stat-label">ORANGE</span>
                <span className="summary-stat-value">
                  {report.summary.orange}
                </span>
              </div>
              <div className="summary-stat">
                <span className="summary-stat-label">GREEN</span>
                <span className="summary-stat-value">
                  {report.summary.green}
                </span>
              </div>
              <div className="summary-stat">
                <span className="summary-stat-label">UNKNOWN</span>
                <span className="summary-stat-value">
                  {report.summary.unknown}
                </span>
              </div>
              <div className="summary-stat">
                <span className="summary-stat-label">Vulnerabilities</span>
                <span className="summary-stat-value">
                  {report.summary.totalVulnerabilities}
                </span>
              </div>
            </div>
          </section>

          <RuntimeCards runtime={report.runtime} />
          <RoadmapView roadmap={report.roadmap} report={report} />
          <RiskTable dependencies={report.dependencies} />
        </>
      ) : null}
    </main>
  );
}

export default App;
