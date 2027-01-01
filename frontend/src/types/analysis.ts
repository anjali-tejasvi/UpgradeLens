export type RiskLevel = 'RED' | 'ORANGE' | 'GREEN' | 'UNKNOWN';

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';

export type VersionSource =
  | 'EXPLICIT'
  | 'PROPERTY'
  | 'DEPENDENCY_MANAGEMENT'
  | 'BOM_MANAGED'
  | 'UNRESOLVED';

export type RoadmapPhase = 'RUNTIME' | 'FRAMEWORK' | 'DEPENDENCY' | 'VERIFY';

export type Priority = 'HIGH' | 'MEDIUM' | 'LOW';

export interface RuntimeComponent {
  product: string;
  currentVersion: string | null;
  latestVersion: string | null;
  isEol: boolean | null;
  eolDate: string | null;
  source: string;
  risk: RiskLevel;
  notes: string | null;
}

export interface RuntimeReport {
  java: RuntimeComponent;
  springBoot: RuntimeComponent;
}

export interface Vulnerability {
  id: string;
  aliases: string[];
  severity: Severity;
  cvssScore: number | null;
  summary: string;
  fixedVersion: string | null;
  url: string;
}

export interface DependencyFinding {
  groupId: string;
  artifactId: string;
  version: string | null;
  versionResolved: boolean;
  versionSource: VersionSource;
  scope: string;
  optional: boolean;
  risk: RiskLevel;
  reasons: string[];
  fixedVersion: string | null;
  fixNote: string | null;
  vulnerabilities: Vulnerability[];
  latestStableVersion: string | null;
  majorVersionBehind: boolean;
}

export interface RoadmapStep {
  order: number;
  phase: RoadmapPhase;
  title: string;
  fromVersion: string | null;
  toVersion: string | null;
  priority: Priority;
  isIntermediateStep: boolean;
  warnings: string[];
}

export interface AnalysisSummary {
  totalDependencies: number;
  red: number;
  orange: number;
  green: number;
  unknown: number;
  totalVulnerabilities: number;
}

export interface FixFirstItem {
  dependency: string;
  currentVersion: string | null;
  latestStableVersion: string | null;
  risk: RiskLevel;
  reason: string;
}

export interface AnalysisReport {
  analyzedAt: string;
  partialData: boolean;
  warnings: string[];
  runtime: RuntimeReport;
  summary: AnalysisSummary;
  dependencies: DependencyFinding[];
  roadmap: RoadmapStep[];
  fixFirst: FixFirstItem[];
}
