import { LuArrowRight, LuGitBranch, LuTriangleAlert } from 'react-icons/lu';
import type { AnalysisReport, RoadmapPhase, RoadmapStep } from '../types/analysis.ts';

interface RoadmapViewProps {
  roadmap: RoadmapStep[];
  report: AnalysisReport;
}

const PHASE_LABEL: Record<RoadmapPhase, string> = {
  RUNTIME: 'Java Runtime',
  FRAMEWORK: 'Spring Boot',
  DEPENDENCY: 'Dependencies',
  VERIFY: 'Verify',
};

export function RoadmapView({ roadmap, report }: RoadmapViewProps) {
  const emptyMessage =
    report.partialData ||
    report.runtime.java.risk === 'UNKNOWN' ||
    report.runtime.springBoot.risk === 'UNKNOWN'
      ? 'Not enough version or end-of-life data to generate an upgrade roadmap.'
      : 'No upgrade steps needed — your runtime and dependencies look up to date.';

  return (
    <section aria-labelledby="roadmap-heading" className="results-section">
      <div className="section-head">
        <h2 id="roadmap-heading" className="section-title">
          Upgrade Roadmap
        </h2>
        <p className="section-sub">
          Staged upgrade sequence — execute steps in order without skipping Spring Boot majors.
        </p>
      </div>

      {roadmap.length === 0 ? (
        <div className="card empty-state">
          <LuGitBranch size={22} aria-hidden="true" />
          <p>{emptyMessage}</p>
        </div>
      ) : (
        <ol className="timeline">
          {roadmap.map((step) => (
            <li key={step.order} className="timeline-item">
              <div className="timeline-marker" aria-hidden="true">
                {step.order}
              </div>
              <div className="card timeline-card">
                <div className="timeline-card-top">
                  <span className="step-kicker">
                    Step {step.order} · {PHASE_LABEL[step.phase]}
                    <span className="sr-only"> (phase {step.phase})</span>
                  </span>
                  <div className="badge-row">
                    <span
                      className={`badge badge-priority badge-priority-${step.priority.toLowerCase()}`}
                    >
                      {step.priority}
                    </span>
                    {step.isIntermediateStep ? (
                      <span className="badge badge-intermediate">
                        Intermediate step
                      </span>
                    ) : null}
                  </div>
                </div>

                <h3 className="timeline-title">{step.title}</h3>

                {step.fromVersion || step.toVersion ? (
                  <div className="step-versions" aria-label="From version to version">
                    <span className="version-chip mono-text">
                      {step.fromVersion ?? '?'}
                    </span>
                    <LuArrowRight size={14} aria-hidden="true" />
                    <span className="version-chip version-chip-target mono-text">
                      {step.toVersion ?? '?'}
                    </span>
                  </div>
                ) : null}

                {step.warnings.length > 0 ? (
                  <div className="step-warnings">
                    <span className="step-warnings-title">
                      <LuTriangleAlert size={14} aria-hidden="true" />
                      Migration notes
                    </span>
                    <ul>
                      {step.warnings.map((warning, idx) => (
                        <li key={idx}>{warning}</li>
                      ))}
                    </ul>
                  </div>
                ) : null}
              </div>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}
