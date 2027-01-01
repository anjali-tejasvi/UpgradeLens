import { LuArrowRight } from 'react-icons/lu';
import type { FixFirstItem } from '../types/analysis.ts';
import { RiskBadge } from './RiskBadge.tsx';

interface FixFirstListProps {
  items: FixFirstItem[];
}

export function FixFirstList({ items }: FixFirstListProps) {
  return (
    <section aria-labelledby="fix-first-heading" className="results-section">
      <div className="section-head">
        <h2 id="fix-first-heading" className="section-title">
          What to fix first
        </h2>
        <p className="section-sub">
          Top priority dependency fixes ordered by severity and major-version lag.
        </p>
      </div>

      {items.length === 0 ? (
        <div className="card fix-first-empty">
          Nothing urgent to fix first.
        </div>
      ) : (
        <ol className="card fix-first-list">
          {items.map((item, idx) => (
            <li key={`${item.dependency}-${idx}`} className="fix-first-item">
              <span className="fix-first-rank" aria-hidden="true">
                {idx + 1}
              </span>
              <div className="fix-first-body">
                <div className="fix-first-top">
                  <span className="fix-first-dep mono-text">{item.dependency}</span>
                  <span className="fix-first-versions mono-text">
                    {item.currentVersion ?? '—'}
                    <LuArrowRight size={13} aria-hidden="true" />
                    {item.latestStableVersion ?? '—'}
                  </span>
                  <RiskBadge risk={item.risk} />
                </div>
                <p className="fix-first-reason">{item.reason}</p>
              </div>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}
