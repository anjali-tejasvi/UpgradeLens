import type { RiskLevel } from '../types/analysis.ts';

export const RISK_LABEL: Record<RiskLevel, string> = {
  RED: 'Critical',
  ORANGE: 'Warning',
  GREEN: 'Healthy',
  UNKNOWN: 'Unknown',
};

export const RISK_MEANING: Record<RiskLevel, string> = {
  RED: 'Past end-of-life or has a critical vulnerability. Fix first.',
  ORANGE: 'High-severity vulnerability or end-of-life within 6 months.',
  GREEN: 'Version resolved, supported and no critical/high vulnerabilities found.',
  UNKNOWN: 'Not enough data to judge. Treat as unverified, not safe.',
};

export const RISK_ORDER: RiskLevel[] = ['RED', 'ORANGE', 'GREEN', 'UNKNOWN'];
