import type { AnalysisReport, RoadmapStep } from '../types/analysis.ts';

interface RoadmapViewProps {
  roadmap: RoadmapStep[];
  report: AnalysisReport;
}

export function RoadmapView({ roadmap, report }: RoadmapViewProps) {
  const emptyMessage =
    report.partialData ||
    report.runtime.java.risk === 'UNKNOWN' ||
    report.runtime.springBoot.risk === 'UNKNOWN'
      ? 'Not enough version or end-of-life data to generate an upgrade roadmap.'
      : 'No upgrade steps needed — your runtime and dependencies look up to date.';

  return (
    <section aria-labelledby="roadmap-heading">
      <h2 id="roadmap-heading" className="section-title">
        Upgrade Roadmap
      </h2>

      {roadmap.length === 0 ? (
        <div className="panel empty-state">{emptyMessage}</div>
      ) : (
        <ol className="roadmap-list">
          {roadmap.map((step) => (
            <li key={step.order} className="panel roadmap-step">
              <div className="roadmap-step-header">
                <div className="roadmap-step-title-group">
                  <span className="step-order">Step {step.order}</span>
                  <span className="badge badge-neutral">{step.phase}</span>
                  <span
                    className={`badge badge-priority-${step.priority.toLowerCase()}`}
                  >
                    {step.priority}
                  </span>
                  {step.isIntermediateStep ? (
                    <span className="badge badge-intermediate">
                      Intermediate step
                    </span>
                  ) : null}
                </div>
                {step.fromVersion || step.toVersion ? (
                  <span className="mono-text step-versions">
                    {step.fromVersion ?? '?'} &rarr; {step.toVersion ?? '?'}
                  </span>
                ) : null}
              </div>

              <h3 className="roadmap-step-title">{step.title}</h3>

              {step.warnings.length > 0 ? (
                <ul className="roadmap-warnings">
                  {step.warnings.map((warning, idx) => (
                    <li key={idx}>{warning}</li>
                  ))}
                </ul>
              ) : null}
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}
