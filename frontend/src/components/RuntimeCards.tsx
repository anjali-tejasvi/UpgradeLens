import type { RiskLevel, RuntimeComponent, RuntimeReport } from '../types/analysis.ts';

interface RuntimeCardsProps {
  runtime: RuntimeReport;
}

export function RuntimeCards({ runtime }: RuntimeCardsProps) {
  return (
    <section aria-labelledby="runtime-heading">
      <h2 id="runtime-heading" className="section-title">
        Runtime Status
      </h2>
      <div className="runtime-grid">
        <RuntimeCard title="Java" component={runtime.java} />
        <RuntimeCard title="Spring Boot" component={runtime.springBoot} />
      </div>
    </section>
  );
}

interface RuntimeCardProps {
  title: string;
  component: RuntimeComponent;
}

function RuntimeCard({ title, component }: RuntimeCardProps) {
  const eolLabel =
    component.isEol === true
      ? 'Past EOL'
      : component.isEol === false
        ? 'Supported'
        : 'Unknown';

  return (
    <article className="panel runtime-card">
      <div className="runtime-card-header">
        <div>
          <h3 className="runtime-card-title">{title}</h3>
          <span className="runtime-source">Source: {component.source}</span>
        </div>
        <RiskBadge risk={component.risk} />
      </div>

      <dl className="runtime-meta">
        <div className="runtime-meta-item">
          <dt>Detected version</dt>
          <dd>{component.currentVersion ?? 'Not detected'}</dd>
        </div>
        <div className="runtime-meta-item">
          <dt>EOL status</dt>
          <dd>{eolLabel}</dd>
        </div>
        <div className="runtime-meta-item">
          <dt>Support end date</dt>
          <dd>{component.eolDate ?? 'Unknown'}</dd>
        </div>
        <div className="runtime-meta-item">
          <dt>Latest version</dt>
          <dd>{component.latestVersion ?? 'Unavailable'}</dd>
        </div>
      </dl>

      {component.notes ? (
        <p className="runtime-notes">{component.notes}</p>
      ) : null}
    </article>
  );
}

function RiskBadge({ risk }: { risk: RiskLevel }) {
  return (
    <span className={`badge badge-risk-${risk.toLowerCase()}`}>{risk}</span>
  );
}
