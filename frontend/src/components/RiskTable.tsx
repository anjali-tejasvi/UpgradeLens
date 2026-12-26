import type { DependencyFinding, Vulnerability } from '../types/analysis.ts';

interface RiskTableProps {
  dependencies: DependencyFinding[];
}

export function RiskTable({ dependencies }: RiskTableProps) {
  return (
    <section aria-labelledby="dependencies-heading">
      <h2 id="dependencies-heading" className="section-title">
        Dependencies
      </h2>

      {dependencies.length === 0 ? (
        <div className="panel empty-state">
          No dependencies were declared in this <code>pom.xml</code>.
        </div>
      ) : (
        <div className="panel table-container">
          <table className="risk-table">
            <thead>
              <tr>
                <th scope="col">Coordinate</th>
                <th scope="col">Version</th>
                <th scope="col">Scope</th>
                <th scope="col">Risk</th>
                <th scope="col">Reasons</th>
                <th scope="col">Vulnerabilities</th>
                <th scope="col">Fixed Version</th>
              </tr>
            </thead>
            <tbody>
              {dependencies.map((dep, index) => (
                <tr key={`${dep.groupId}:${dep.artifactId}:${index}`}>
                  <td className="mono-cell">
                    {dep.groupId}:{dep.artifactId}
                  </td>
                  <td>
                    <div className="version-cell">
                      <span className="mono-text">
                        {dep.versionResolved && dep.version
                          ? dep.version
                          : (dep.version ?? 'Unresolved')}
                      </span>
                      <span className="badge badge-neutral">
                        {dep.versionSource}
                      </span>
                    </div>
                  </td>
                  <td>
                    <span>{dep.scope}</span>
                    {dep.optional ? (
                      <span className="badge badge-neutral optional-badge">
                        optional
                      </span>
                    ) : null}
                  </td>
                  <td>
                    <span
                      className={`badge badge-risk-${dep.risk.toLowerCase()}`}
                    >
                      {dep.risk}
                    </span>
                  </td>
                  <td>
                    {dep.reasons.length > 0 ? (
                      <ul className="compact-list">
                        {dep.reasons.map((reason, rIdx) => (
                          <li key={rIdx}>{reason}</li>
                        ))}
                      </ul>
                    ) : (
                      '—'
                    )}
                  </td>
                  <td>
                    <VulnerabilityList vulnerabilities={dep.vulnerabilities} />
                  </td>
                  <td>
                    {dep.fixedVersion ? (
                      <span className="mono-text fix-version">
                        {dep.fixedVersion}
                      </span>
                    ) : dep.fixNote ? (
                      <span className="fix-note">{dep.fixNote}</span>
                    ) : (
                      '—'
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
    return <span className="muted-text">None</span>;
  }

  return (
    <ul className="vuln-list">
      {vulnerabilities.map((vuln) => {
        const displayLabel =
          vuln.aliases.length > 0 ? `${vuln.aliases[0]} (${vuln.id})` : vuln.id;

        return (
          <li key={vuln.id} className="vuln-item">
            <span
              className={`badge badge-sev-${vuln.severity.toLowerCase()}`}
            >
              {vuln.severity}
            </span>{' '}
            <a
              href={vuln.url}
              target="_blank"
              rel="noopener noreferrer"
              className="vuln-link"
              title={vuln.summary}
            >
              {displayLabel}
            </a>
          </li>
        );
      })}
    </ul>
  );
}
