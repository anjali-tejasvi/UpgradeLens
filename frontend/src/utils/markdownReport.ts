import type {
  AnalysisReport,
  DependencyFinding,
  RuntimeComponent,
  Vulnerability,
} from '../types/analysis.ts';

function escapeCell(value: string | null | undefined): string {
  if (value === null || value === undefined || value === '') {
    return '—';
  }
  return value.replace(/\r?\n/g, ' ').replace(/\|/g, '\\|');
}

function formatEolStatus(isEol: boolean | null): string {
  if (isEol === true) return 'Past EOL';
  if (isEol === false) return 'Supported';
  return 'Unknown';
}

function formatRuntimeRow(label: string, component: RuntimeComponent): string {
  return `| ${escapeCell(label)} | ${escapeCell(component.currentVersion ?? 'Not detected')} | ${escapeCell(component.latestVersion ?? 'Unavailable')} | ${escapeCell(formatEolStatus(component.isEol))} | ${escapeCell(component.eolDate ?? 'Unknown')} | ${escapeCell(component.risk)} | ${escapeCell(component.notes)} |`;
}

function formatVulnerabilitiesCell(vulnerabilities: Vulnerability[]): string {
  if (vulnerabilities.length === 0) {
    return 'None';
  }
  return vulnerabilities
    .map((v) => {
      const label = v.aliases.length > 0 ? `${v.aliases[0]} (${v.id})` : v.id;
      const safeLabel = escapeCell(label);
      const safeUrl = v.url.replace(/\r?\n/g, '');
      return `${escapeCell(v.severity)} [${safeLabel}](${safeUrl})`;
    })
    .join('<br>');
}

function formatDependencyRow(dep: DependencyFinding): string {
  const coordinate = `${dep.groupId}:${dep.artifactId}`;
  const version =
    dep.versionResolved && dep.version
      ? dep.version
      : (dep.version ?? 'Unresolved');
  const latest = dep.latestStableVersion
    ? dep.majorVersionBehind
      ? `${dep.latestStableVersion} (major behind)`
      : dep.latestStableVersion
    : '—';
  const scope = dep.optional ? `${dep.scope} (optional)` : dep.scope;
  const fix = dep.fixedVersion ?? dep.fixNote ?? '—';

  return `| ${escapeCell(coordinate)} | ${escapeCell(version)} | ${escapeCell(latest)} | ${escapeCell(dep.versionSource)} | ${escapeCell(scope)} | ${escapeCell(dep.risk)} | ${escapeCell(fix)} | ${formatVulnerabilitiesCell(dep.vulnerabilities)} |`;
}

export function buildMarkdownReport(report: AnalysisReport): string {
  const lines: string[] = [];

  lines.push('# UpgradeLens Report');
  lines.push('');
  lines.push(`Analyzed at: \`${report.analyzedAt}\``);

  if (report.partialData || report.warnings.length > 0) {
    lines.push('');
    lines.push(
      '> **Partial Data Warning:** Some checks could not be completed or were capped.',
    );
    for (const warning of report.warnings) {
      lines.push(`> - ${warning.replace(/\r?\n/g, ' ')}`);
    }
  }

  lines.push('');
  lines.push('## What to Fix First');
  lines.push('');
  if (report.fixFirst.length === 0) {
    lines.push('Nothing urgent to fix first.');
  } else {
    report.fixFirst.forEach((item, index) => {
      const current = item.currentVersion ?? '—';
      const latest = item.latestStableVersion ?? '—';
      const safeReason = item.reason.replace(/\r?\n/g, ' ');
      lines.push(
        `${index + 1}. **${item.dependency}** (\`${current}\` -> \`${latest}\`) — **${item.risk}** — ${safeReason}`,
      );
    });
  }

  lines.push('');
  lines.push('## Runtime');
  lines.push('');
  lines.push(
    '| Component | Version | Latest | EOL Status | EOL Date | Risk | Notes |',
  );
  lines.push('| --- | --- | --- | --- | --- | --- | --- |');
  lines.push(formatRuntimeRow('Java (Eclipse Temurin)', report.runtime.java));
  lines.push(formatRuntimeRow('Spring Boot', report.runtime.springBoot));

  lines.push('');
  lines.push('## Summary');
  lines.push('');
  lines.push(`- **Total dependencies:** ${report.summary.totalDependencies}`);
  lines.push(`- **RED:** ${report.summary.red}`);
  lines.push(`- **ORANGE:** ${report.summary.orange}`);
  lines.push(`- **GREEN:** ${report.summary.green}`);
  lines.push(`- **UNKNOWN:** ${report.summary.unknown}`);
  lines.push(
    `- **Total vulnerabilities:** ${report.summary.totalVulnerabilities}`,
  );

  lines.push('');
  lines.push('## Dependencies');
  lines.push('');
  if (report.dependencies.length === 0) {
    lines.push('No dependencies were declared in this `pom.xml`.');
  } else {
    lines.push(
      '| Coordinate | Version | Latest | Source | Scope | Risk | Fixed Version | Vulnerabilities |',
    );
    lines.push('| --- | --- | --- | --- | --- | --- | --- | --- |');
    for (const dep of report.dependencies) {
      lines.push(formatDependencyRow(dep));
    }
  }

  lines.push('');
  lines.push('## Upgrade Roadmap');
  lines.push('');
  if (report.roadmap.length === 0) {
    const emptyMsg =
      report.partialData ||
      report.runtime.java.risk === 'UNKNOWN' ||
      report.runtime.springBoot.risk === 'UNKNOWN'
        ? 'Not enough version or end-of-life data to generate an upgrade roadmap.'
        : 'No upgrade steps needed — your runtime and dependencies look up to date.';
    lines.push(emptyMsg);
  } else {
    for (const step of report.roadmap) {
      const versions =
        step.fromVersion || step.toVersion
          ? ` (${step.fromVersion ?? '?'} -> ${step.toVersion ?? '?'})`
          : '';
      const intermediate = step.isIntermediateStep ? ' [Intermediate step]' : '';
      lines.push(
        `${step.order}. **[${step.phase}]** ${step.title}${versions} — Priority: **${step.priority}**${intermediate}`,
      );
      for (const warning of step.warnings) {
        lines.push(`   - ${warning.replace(/\r?\n/g, ' ')}`);
      }
    }
  }

  lines.push('');
  return lines.join('\n');
}
