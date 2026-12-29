import { LuExternalLink, LuShield } from 'react-icons/lu';
import type { DependencyFinding, Severity, Vulnerability } from '../types/analysis.ts';
import { RISK_LABEL, RISK_MEANING, RISK_ORDER } from '../utils/risk.ts';
import { RiskBadge } from './RiskBadge.tsx';

interface RiskTableProps {
  dependencies: DependencyFinding[];
}

const SEVERITY_RANK: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];

const VERSION_SOURCE_LABEL: Record<DependencyFinding['versionSource'], string> = {
  EXPLICIT: 'Explicit',
  PROPERTY: 'Property',
  DEPENDENCY_MANAGEMENT: 'Dep. management',
  BOM_MANAGED: 'BOM managed',
  UNRESOLVED: 'Unresolved',
};

export function RiskTable({ dependencies }: RiskTableProps) {
  return (
    <section aria-labelledby="dependencies-heading" className="results-section">
      <div className="section-head">
        <h2 id="dependencies-heading" className="section-title">
          Dependencies
        </h2>
        <p className="section-sub">
          Ordered by risk (RED, ORANGE, GREEN, UNKNOWN). Vulnerabilities sourced from OSV.dev.
        </p>
      </div>

      <ul className="risk-legend" aria-label="Risk level definitions">
        {RISK_ORDER.map((risk) => (
          <li key={risk}>
            <RiskBadge risk={risk} />
            <span>
              <strong>{RISK_LABEL[risk]}:</strong> {RISK_MEANING[risk]}
            </span>
          </li>
        ))}
      </ul>

      {dependencies.length === 0 ? (
        <div className="card empty-state">
          <LuShield size={22} aria-hidden="true" />
          <p>
            No dependencies were declared in this <code>pom.xml</code>.
          </p>
        </div>
      ) : (
        <div className="card table-container">
          <table className="risk-table">
            <thead>
              <tr>
                <th scope="col">Coordinate</th>
                <th scope="col">Version</th>
                <th scope="col">Latest</th>
                <th scope="col">Scope</th>
                <th scope="col">Risk</th>
                <th scope="col">Reasons</th>
                <th scope="col">Vulnerabilities</th>
                <th scope="col">Fixed version</th>
              </tr>
            </thead>
            <tbody>
              {dependencies.map((dep, index) => (
                <tr
                  key={`${dep.groupId}:${dep.artifactId}:${index}`}
                  className={`risk-row risk-row-${dep.risk.toLowerCase()}`}
                >
                  <td>
                    <div className="coord">
                      <span className="coord-artifact" aria-hidden="true">
                        {dep.artifactId}
                      </span>
                      <span className="coord-full mono-text">
                        {dep.groupId}:{dep.artifactId}
                      </span>
                    </div>
                  </td>
                  <td>
                    <div className="version-cell">
                      <span
                        className={`mono-text ${dep.versionResolved ? '' : 'text-muted'}`}
                      >
                        {dep.version ?? 'Unresolved'}
                      </span>
                      <span
                        className={`badge badge-source ${dep.versionSource === 'UNRESOLVED' ? 'badge-source-unresolved' : ''}`}
                        title={`Version source: ${dep.versionSource}`}
                      >
                        {VERSION_SOURCE_LABEL[dep.versionSource]}
                      </span>
                    </div>
                  </td>
                  <td>
                    <div className="version-cell">
                      {dep.latestStableVersion ? (
                        <span className="mono-text">{dep.latestStableVersion}</span>
                      ) : (
                        <span className="text-muted">—</span>
                      )}
                      {dep.majorVersionBehind ? (
                        <span className="badge badge-neutral">major behind</span>
                      ) : null}
                    </div>
                  </td>
                  <td>
                    <div className="scope-cell">
                      <span className="mono-text">{dep.scope}</span>
                      {dep.optional ? (
                        <span className="badge badge-neutral">optional</span>
                      ) : null}
                    </div>
                  </td>
                  <td>
                    <RiskBadge risk={dep.risk} />
                  </td>
                  <td>
                    {dep.reasons.length > 0 ? (
                      <ul className="reasons-list">
                        {dep.reasons.map((reason, rIdx) => (
                          <li key={rIdx}>{reason}</li>
                        ))}
                      </ul>
                    ) : (
                      <span className="text-muted">—</span>
                    )}
                  </td>
                  <td>
                    <VulnerabilityList vulnerabilities={dep.vulnerabilities} />
                  </td>
                  <td>
                    {dep.fixedVersion ? (
                      <span className="fix-version mono-text">
                        {dep.fixedVersion}
                      </span>
                    ) : dep.fixNote ? (
                      <span className="fix-note">{dep.fixNote}</span>
                    ) : (
                      <span className="text-muted">—</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function VulnerabilityList({
  vulnerabilities,
}: {
  vulnerabilities: Vulnerability[];
}) {
  if (vulnerabilities.length === 0) {
    return <span className="text-muted">None</span>;
  }

  const counts = SEVERITY_RANK.map((severity) => ({
    severity,
    count: vulnerabilities.filter((v) => v.severity === severity).length,
  })).filter((entry) => entry.count > 0);

  return (
    <details className="vuln-details">
      <summary>
        <span className="vuln-count">
          {vulnerabilities.length}{' '}
          {vulnerabilities.length === 1 ? 'advisory' : 'advisories'}
        </span>
        <span className="vuln-breakdown">
          {counts.map(({ severity, count }) => (
            <span
              key={severity}
              className={`badge badge-sev badge-sev-${severity.toLowerCase()}`}
            >
              {count} {severity}
            </span>
          ))}
        </span>
      </summary>
      <ul className="vuln-list">
        {vulnerabilities.map((vuln) => {
          const displayLabel =
            vuln.aliases.length > 0 ? `${vuln.aliases[0]} (${vuln.id})` : vuln.id;

          return (
            <li key={vuln.id} className="vuln-item">
              <span
                className={`badge badge-sev badge-sev-${vuln.severity.toLowerCase()}`}
              >
                {vuln.severity}
              </span>
              <div className="vuln-body">
                <a
                  href={vuln.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="vuln-link"
                >
                  {displayLabel}
                  <LuExternalLink size={12} aria-hidden="true" />
                </a>
                {vuln.summary ? (
                  <span className="vuln-summary">{vuln.summary}</span>
                ) : null}
              </div>
            </li>
          );
        })}
      </ul>
    </details>
  );
}
