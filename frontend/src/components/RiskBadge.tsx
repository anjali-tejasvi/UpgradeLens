import type { RiskLevel } from '../types/analysis.ts';
import { RISK_MEANING } from '../utils/risk.ts';

export function RiskBadge({ risk }: { risk: RiskLevel }) {
  return (
    <span
      className={`badge badge-risk badge-risk-${risk.toLowerCase()}`}
      title={RISK_MEANING[risk]}
    >
      <span className="badge-dot" aria-hidden="true" />
      {risk}
    </span>
  );
}
