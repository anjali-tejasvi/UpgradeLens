import type { ReactNode } from 'react';
import { LuArrowRight, LuLayers, LuTerminal } from 'react-icons/lu';
import type { RuntimeComponent, RuntimeReport } from '../types/analysis.ts';
import { RiskBadge } from './RiskBadge.tsx';

interface RuntimeCardsProps {
  runtime: RuntimeReport;
}

export function RuntimeCards({ runtime }: RuntimeCardsProps) {
  return (
    <section aria-labelledby="runtime-heading" className="results-section">
      <div className="section-head">
        <h2 id="runtime-heading" className="section-title">
          Runtime Status
        </h2>
        <p className="section-sub">
          OSS end-of-life status for detected Java and Spring Boot versions.
        </p>
      </div>
      <div className="runtime-grid">
        <RuntimeCard
          title="Java (Eclipse Temurin)"
          icon={<LuTerminal size={17} aria-hidden="true" />}
          component={runtime.java}
        />
        <RuntimeCard
          title="Spring Boot"
          icon={<LuLayers size={17} aria-hidden="true" />}
          component={runtime.springBoot}
        />
      </div>
    </section>
  );
}

interface RuntimeCardProps {
  title: string;
  icon: ReactNode;
  component: RuntimeComponent;
}

function eolText(component: RuntimeComponent): string {
  if (component.isEol === true) return 'Past end-of-life';
  if (component.isEol === false) return 'Supported';
  return 'Unknown';
}

function RuntimeCard({ title, icon, component }: RuntimeCardProps) {
  return (
    <article className="card runtime-card">
      <div className="runtime-card-header">
        <div className="runtime-card-heading">
          <span className="runtime-icon">{icon}</span>
          <div>
            <h3 className="runtime-card-title">{title}</h3>
            <span className="runtime-source">Source: {component.source}</span>
          </div>
        </div>
        <RiskBadge risk={component.risk} />
      </div>

      <div className="version-jump" aria-label="Detected version and latest version">
        <div className="version-box">
          <span className="version-box-label">Detected</span>
          <span className="version-box-value mono-text">
            {component.currentVersion ?? 'Not detected'}
          </span>
        </div>
        <LuArrowRight size={16} className="version-jump-arrow" aria-hidden="true" />
        <div className="version-box">
          <span className="version-box-label">Latest</span>
          <span className="version-box-value mono-text">
            {component.latestVersion ?? 'Unavailable'}
          </span>
        </div>
      </div>

      <dl className="runtime-meta">
        <div className="runtime-meta-item">
          <dt>EOL status</dt>
          <dd>{eolText(component)}</dd>
        </div>
        <div className="runtime-meta-item">
          <dt>Support end date</dt>
          <dd className="mono-text">{component.eolDate ?? 'Unknown'}</dd>
        </div>
      </dl>

      {component.notes ? (
        <p className="runtime-notes">{component.notes}</p>
      ) : null}
    </article>
  );
}
