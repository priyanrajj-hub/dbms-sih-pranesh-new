import type { ScanResult } from '../api';
import { CopyButton } from './CopyButton';

interface Props {
  scan: ScanResult;
}

export function ScanInsights({ scan }: Props) {
  const vulns = scan.vulnerabilities.findings;
  const sec = scan.security?.findings || [];
  const kev = vulns.filter((v) => v.in_kev).length;
  const critV = vulns.filter((v) => v.severity === 'critical').length;
  const highV = vulns.filter((v) => v.severity === 'high').length;
  const taintCnt = sec.filter((s) => s.category === 'taint').length;
  const secretCnt = sec.filter((s) => s.category === 'secret').length;
  const apiCnt = sec.filter((s) => s.category === 'api').length;

  // Transparent deterministic risk score (0 = lowest risk, 100 = highest)
  const risk = Math.min(
    100,
    kev * 25 +
      critV * 18 +
      highV * 9 +
      secretCnt * 22 +
      taintCnt * 14 +
      apiCnt * 5 +
      (scan.metadata.incomplete ? 8 : 0),
  );
  const riskTone = risk >= 65 ? 'var(--danger)' : risk >= 30 ? 'var(--warn)' : 'var(--ok)';

  // Build real upgrade commands from fixed_versions
  const pipFixes = new Map<string, string>();
  const npmFixes = new Map<string, string>();
  for (const v of vulns) {
    const fix = v.fixed_versions[0];
    if (!fix) continue;
    const comp = scan.components.find((c) => c.key === v.component_key);
    if (comp?.ecosystem === 'pypi') pipFixes.set(v.component_name, fix);
    if (comp?.ecosystem === 'npm') npmFixes.set(v.component_name, fix);
  }
  const upgradeCmds: string[] = [];
  if (pipFixes.size > 0) {
    upgradeCmds.push(`pip install ${Array.from(pipFixes.entries()).slice(0, 8).map(([n, ver]) => `${n}>=${ver}`).join(' ')}`);
  }
  if (npmFixes.size > 0) {
    upgradeCmds.push(`npm install ${Array.from(npmFixes.entries()).slice(0, 8).map(([n, ver]) => `${n}@${ver}`).join(' ')}`);
  }

  // Licence distribution
  const licCounts = new Map<string, number>();
  for (const c of scan.components) {
    const label = c.licenses[0] || 'NOASSERTION';
    licCounts.set(label, (licCounts.get(label) || 0) + 1);
  }
  const topLicenses = Array.from(licCounts.entries()).sort((a, b) => b[1] - a[1]).slice(0, 5);
  const maxLic = topLicenses[0]?.[1] || 1;

  const briefMd = [
    `# Security Brief — ${scan.metadata.root_name}`,
    `- Risk score: **${risk}/100** (${kev} KEV, ${critV} critical CVEs, ${highV} high CVEs, ${taintCnt} taint paths, ${secretCnt} redacted secrets, ${apiCnt} API/auth issues)`,
    `- Inventory: ${scan.components.length} components across ${scan.metadata.ecosystems_detected.join(', ') || 'none'}`,
    ...(upgradeCmds.length > 0 ? ['\n## Suggested Upgrades', ...upgradeCmds.map((c) => `- \`${c}\``)] : []),
  ].join('\n');

  return (
    <div className="panel rounded-[6px] p-4 space-y-4 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border)] pb-3">
        <div className="flex items-center gap-3">
          <div className="tabular font-mono text-2xl font-bold tracking-tight" style={{ color: riskTone }}>
            {risk}
            <span className="text-xs font-normal text-[var(--ink-muted)]">/100</span>
          </div>
          <div>
            <div className="font-medium text-[var(--ink)]">Deterministic risk index</div>
            <div className="font-mono text-[11px] text-[var(--ink-muted)]">
              {kev} KEV · {critV} crit / {highV} high CVE · {taintCnt} taint · {apiCnt} API · {secretCnt} secret
            </div>
          </div>
        </div>
        <CopyButton text={briefMd} label="Copy brief (MD)" />
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        <div className="space-y-2">
          <div className="font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">Top licences</div>
          <div className="space-y-1.5">
            {topLicenses.map(([lic, cnt]) => (
              <div key={lic} className="grid grid-cols-12 items-center gap-2 font-mono text-[11px]">
                <span className="col-span-4 truncate text-[var(--ink-secondary)]" title={lic}>{lic}</span>
                <div className="col-span-6 h-1.5 overflow-hidden rounded bg-[var(--surface-subtle)]">
                  <div className="h-full bg-[var(--accent)]" style={{ width: `${Math.max(4, Math.round((cnt / maxLic) * 100))}%` }} />
                </div>
                <span className="tabular col-span-2 text-right text-[var(--ink-muted)]">{cnt}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="space-y-2">
          <div className="font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">Quick upgrade commands</div>
          {upgradeCmds.length === 0 ? (
            <p className="text-[var(--ink-muted)]">No pinned upgrade versions listed for current advisories.</p>
          ) : (
            <div className="space-y-1.5">
              {upgradeCmds.map((cmd, idx) => (
                <div key={idx} className="flex items-center justify-between gap-2 rounded bg-[var(--surface-subtle)] px-2.5 py-1.5 font-mono text-[10px]">
                  <span className="truncate text-[var(--ink)]">{cmd}</span>
                  <CopyButton text={cmd} label="Copy" />
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
