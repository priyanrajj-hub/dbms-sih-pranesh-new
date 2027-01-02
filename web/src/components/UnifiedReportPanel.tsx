import { useMemo, useState } from 'react';
import { Download, FileText, Search } from 'lucide-react';
import type { BountyTriageReport, CodeAuditReport, FullReviewReport, LighthouseSecurityFinding } from '../api';
import { CopyButton } from './CopyButton';

type SevKey = 'most_critical' | 'critical' | 'high' | 'medium' | 'low' | 'info';
type SrcKey = 'live_cve' | 'repo_code' | 'web_finding' | 'html_diag' | 'pasted_code' | 'lighthouse';

export interface UnifiedRow {
  id: string;
  severityLevel: SevKey;
  errorType: string;
  source: SrcKey;
  ruleOrId: string;
  cwe: string;
  owasp: string;
  location: string;
  line: number | null;
  title: string;
  codeSnap: string;
  verdict: string;
  confidencePct: number | null;
  remediation: string;
  patchCode: string;
}

const SEV_META: Array<{ key: SevKey; label: string; color: string; bg: string; border: string }> = [
  { key: 'most_critical', label: 'Most Critical', color: '#ffffff', bg: '#7f1d1d', border: '#991b1b' },
  { key: 'critical', label: 'Critical', color: '#fecaca', bg: '#991b1b', border: '#b91c1c' },
  { key: 'high', label: 'High', color: '#fed7aa', bg: '#9a3412', border: '#c2410c' },
  { key: 'medium', label: 'Medium', color: 'var(--warn)', bg: 'var(--warn-soft)', border: 'var(--warn-border)' },
  { key: 'low', label: 'Low', color: 'var(--accent)', bg: 'var(--accent-soft)', border: 'var(--border-strong)' },
  { key: 'info', label: 'Info / Noise', color: 'var(--ink-muted)', bg: 'var(--surface-subtle)', border: 'var(--border)' },
];

const SEV_RANK: Record<SevKey, number> = {
  most_critical: 0,
  critical: 1,
  high: 2,
  medium: 3,
  low: 4,
  info: 5,
};

const SRC_LABELS: Record<SrcKey, string> = {
  live_cve: 'Live CVE',
  repo_code: 'Repo Code',
  web_finding: 'Web Finding',
  html_diag: 'HTML / DOM',
  pasted_code: 'Pasted Code',
  lighthouse: 'Lighthouse JSON',
};

function sevMeta(key: SevKey) {
  return SEV_META.find((m) => m.key === key) || SEV_META[5];
}

function classifyErrorType(ruleId: string, category: string, title: string): string {
  const r = ruleId.toLowerCase();
  const c = category.toLowerCase();
  const t = title.toLowerCase();
  if (r.includes('syntax')) return 'Syntax / Parse Error';
  if (r.includes('host-')) return 'Hosting / Deployment Error';
  if (r.includes('sql') || t.includes('sql injection')) return 'SQL Injection';
  if (r.includes('secret') || r.includes('gitleaks') || c === 'secret' || c === 'leak') return 'Secret / Credential Leak';
  if (r.includes('cookie')) return 'Cookie / Session Flag';
  if (r.includes('hdr-') || r.includes('clickjack') || r.includes('csp') || r.includes('hsts') || r.includes('cors')) return 'HTTP Security Header / CORS';
  if (r.includes('tls')) return 'TLS / Certificate';
  if (r.includes('outdated-lib') || c === 'dependency') return 'Vulnerable Library / CVE';
  if (r.includes('js-')) return 'JS Bundle Sink / Leak';
  if (r.includes('sri')) return 'Subresource Integrity (SRI)';
  if (r.includes('seo-')) return 'SEO Hygiene';
  if (r.includes('a11y-')) return 'Accessibility';
  if (r.includes('html-')) return 'HTML / DOM Error';
  if (r.includes('banner')) return 'Info / Version Banner';
  if (r.includes('robots') || r.includes('sourcemap')) return 'Metadata / Source Map';
  if (c === 'taint' || c === 'api') return 'Taint / API Security';
  if (c === 'iac') return 'Config / IaC';
  if (c === 'bug') return 'Code / Logic Bug';
  if (c === 'sast') return 'SAST / Code Security';
  return category ? category.toUpperCase() : 'Finding';
}

function mapRawSev(sev: string, { inKev = false, isNoise = false, isSecret = false } = {}): SevKey {
  if (isNoise) return 'info';
  if (inKev || isSecret) return 'most_critical';
  const s = sev.toLowerCase();
  if (s === 'critical') return 'critical';
  if (s === 'high') return 'high';
  if (s === 'medium' || s === 'moderate') return 'medium';
  if (s === 'low') return 'low';
  return 'info';
}

function buildUnifiedRows(
  review: FullReviewReport | null,
  bounty: BountyTriageReport | null,
  codeAudit: CodeAuditReport | null,
  lhFindings: LighthouseSecurityFinding[] | null,
): UnifiedRow[] {
  const rows: UnifiedRow[] = [];
  const bountyById = new Map<string, { finalClass: string; sev: string; conf: number }>();
  if (bounty) {
    for (const it of bounty.items) {
      bountyById.set(it.item_id, { finalClass: it.final_class, sev: it.severity_level, conf: it.confidence_pct });
    }
  }

  if (review) {
    const epssById = new Map<string, number>();
    for (const lib of review.web_audit.detected_libs || []) {
      for (const adv of lib.advisories || []) {
        if (typeof adv.epss_score === 'number') epssById.set(adv.id, adv.epss_score);
      }
    }
    // 1. Confirmed-live CVEs
    for (const it of review.applicability?.items || []) {
      if (it.status !== 'confirmed_live') continue;
      const b = bountyById.get(`CVE-${it.vuln_id}`);
      const epss = epssById.get(it.vuln_id);
      const sevLevel = (b?.sev && b.sev in SEV_RANK ? b.sev : mapRawSev(it.severity, { inKev: it.in_kev })) as SevKey;
      rows.push({
        id: `CVE-${it.vuln_id}`,
        severityLevel: sevLevel,
        errorType: it.in_kev ? 'KEV Vulnerable Library' : 'Vulnerable Library / CVE',
        source: 'live_cve',
        ruleOrId: it.vuln_id,
        cwe: 'CWE-1104',
        owasp: 'A06:2021',
        location: it.evidence || `${it.package}@${it.version || '?'}`,
        line: null,
        title: `${it.package}@${it.version || '?'} — ${it.vuln_id}${epss !== undefined ? ` (EPSS ${(epss * 100).toFixed(1)}%)` : ''}`,
        codeSnap: `<script src="${it.evidence || it.package}">  // loaded live${it.in_kev ? ' [CISA KEV]' : ''}`,
        verdict: b?.finalClass || 'confirmed_live',
        confidencePct: b?.conf ?? null,
        remediation: it.fixed_version ? `Upgrade ${it.package} to >= ${it.fixed_version}.` : it.reason,
        patchCode: it.fixed_version ? `// upgrade ${it.package}@${it.version || '*'} -> ${it.package}@${it.fixed_version}` : '',
      });
    }

    // 2. Linked GitHub repo code findings (with line-numbered redacted snaps & patches)
    for (const cf of review.code_findings || []) {
      const isFixture = cf.context === 'test' || cf.context === 'fixture' || cf.file.toLowerCase().startsWith('tests/');
      const sevLevel = mapRawSev(cf.severity, {
        isNoise: isFixture,
        isSecret: !isFixture && (cf.category === 'secret' || cf.category === 'leak'),
      });
      rows.push({
        id: `REPO-${cf.id}`,
        severityLevel: sevLevel,
        errorType: classifyErrorType(cf.rule_id, cf.category, cf.title),
        source: 'repo_code',
        ruleOrId: cf.rule_id,
        cwe: cf.cwe || '',
        owasp: (cf.owasp || '').split('-')[0],
        location: `${cf.file}${cf.line ? `:${cf.line}` : ''}`,
        line: cf.line ?? null,
        title: isFixture ? `${cf.title} [test fixture]` : cf.title,
        codeSnap: cf.code_excerpt || cf.snippet || '',
        verdict: isFixture ? 'out_of_scope_noise' : 'repo_finding',
        confidencePct: isFixture ? 100 : null,
        remediation: cf.remediation,
        patchCode: cf.patch_suggestion || '',
      });
    }

    // 3. Raw passive web audit findings (skip WEB-OUTDATED-LIB if already represented as individual live CVE rows)
    const hasLiveCves = (review.applicability?.items || []).some((it) => it.status === 'confirmed_live');
    for (const wf of review.web_audit.findings) {
      if (hasLiveCves && wf.rule_id === 'WEB-OUTDATED-LIB') continue;
      const isNoise = wf.rule_id === 'WEB-NO-CACHE-CONTROL' || wf.rule_id.startsWith('WEB-SEO-') || wf.rule_id.startsWith('WEB-A11Y-');
      const isSecret = wf.rule_id.startsWith('WEB-SECRET-');
      rows.push({
        id: `WEB-${wf.id}`,
        severityLevel: mapRawSev(wf.severity, { isNoise, isSecret }),
        errorType: classifyErrorType(wf.rule_id, wf.category, wf.title),
        source: 'web_finding',
        ruleOrId: wf.rule_id,
        cwe: wf.cwe || '',
        owasp: (wf.owasp || '').split('-')[0],
        location: wf.file,
        line: wf.line ?? null,
        title: wf.title,
        codeSnap: wf.snippet || `${wf.rule_id} (${wf.file})`,
        verdict: isNoise ? 'out_of_scope_noise' : (wf.severity === 'low' ? 'informational_only' : 'needs_manual_triage'),
        confidencePct: null,
        remediation: wf.remediation,
        patchCode: '',
      });
    }

    // 4. HTML/DOM/a11y/SEO diagnostics with exact line numbers & elements
    for (const dg of review.web_audit.diagnostics || []) {
      const isNoise = dg.code.startsWith('WEB-SEO-') || dg.code.startsWith('WEB-A11Y-') || dg.code === 'WEB-NO-CACHE-CONTROL';
      rows.push({
        id: `DIAG-${dg.code}-${dg.line ?? '0'}-${rows.length}`,
        severityLevel: mapRawSev(dg.severity, { isNoise }),
        errorType: classifyErrorType(dg.code, dg.category, dg.message),
        source: 'html_diag',
        ruleOrId: dg.code,
        cwe: '',
        owasp: '',
        location: `${review.url}${dg.line ? `:${dg.line}` : ''}`,
        line: dg.line ?? null,
        title: dg.message,
        codeSnap: dg.element || dg.message,
        verdict: isNoise ? 'out_of_scope_noise' : 'informational_only',
        confidencePct: null,
        remediation: dg.fix || '',
        patchCode: '',
      });
    }
  }

  // 5. Pasted code analyzer results (when run in the same session)
  if (codeAudit) {
    for (const cf of codeAudit.findings) {
      rows.push({
        id: `CODE-${cf.id}`,
        severityLevel: mapRawSev(cf.severity, { isSecret: cf.category === 'secret' || cf.category === 'leak' }),
        errorType: classifyErrorType(cf.rule_id, cf.category, cf.title),
        source: 'pasted_code',
        ruleOrId: cf.rule_id,
        cwe: cf.cwe || '',
        owasp: '',
        location: `${cf.file}${cf.line ? `:${cf.line}` : ''}`,
        line: cf.line ?? null,
        title: cf.title,
        codeSnap: cf.code_excerpt || '',
        verdict: cf.verification || cf.source,
        confidencePct: null,
        remediation: cf.remediation,
        patchCode: cf.patch_code || '',
      });
    }
  }

  if (lhFindings && lhFindings.length > 0) {
    for (const lf of lhFindings) {
      rows.push({
        id: `LH-${lf.id}`,
        severityLevel: mapRawSev(lf.severity),
        errorType: lf.error_type,
        source: 'lighthouse',
        ruleOrId: lf.rule_id,
        cwe: lf.rule_id === 'LH-VULNERABLE-LIB' ? 'CWE-1104' : '',
        owasp: lf.rule_id === 'LH-VULNERABLE-LIB' ? 'A06:2021' : '',
        location: lf.location,
        line: null,
        title: lf.title,
        codeSnap: lf.code_snap,
        verdict: 'lighthouse_verified',
        confidencePct: null,
        remediation: lf.remediation,
        patchCode: '',
      });
    }
  }

  rows.sort((a, b) => SEV_RANK[a.severityLevel] - SEV_RANK[b.severityLevel] || a.source.localeCompare(b.source) || a.location.localeCompare(b.location));
  return rows;
}

function renderUnifiedMarkdown(rows: UnifiedRow[], target: string, counts: Record<SevKey, number>): string {
  const lines = [
    `# Full Bug-Bounty & Code Review Report — ${target}`,
    '',
    `- **Generated:** ${new Date().toISOString()}`,
    `- **Total Items:** ${rows.length}`,
    `- **Levels:** ${SEV_META.map((m) => `${m.label}: ${counts[m.key]}`).join(' · ')}`,
    '',
    '> Defensive security & code quality report generated from passive inspection and static analysis. Secrets are redacted. Zero exploit payloads included.',
    '',
    '| # | Level | Type | Source | Location / Line | Rule / ID | Verdict | Title |',
    '|---|---|---|---|---|---|---|---|',
  ];
  rows.forEach((r, idx) => {
    lines.push(
      `| ${idx + 1} | **${sevMeta(r.severityLevel).label}** | ${r.errorType} | ${SRC_LABELS[r.source]} | \`${r.location}\` | \`${r.ruleOrId}\` | \`${r.verdict}\` | ${r.title.replace(/\|/g, '/')} |`,
    );
  });
  lines.push('', '## Detailed Line Snaps & Fixes', '');
  rows.forEach((r, idx) => {
    lines.push(`### ${idx + 1}. [${sevMeta(r.severityLevel).label}] ${r.title}`);
    lines.push(`- **Type:** ${r.errorType} | **Source:** ${SRC_LABELS[r.source]} | **Rule:** \`${r.ruleOrId}\`${r.cwe ? ` | **CWE:** \`${r.cwe}\`` : ''}${r.owasp ? ` | **OWASP:** \`${r.owasp}\`` : ''}`);
    lines.push(`- **Location:** \`${r.location}\` | **Verdict:** \`${r.verdict}\`${r.confidencePct !== null ? ` (${r.confidencePct.toFixed(0)}% conf)` : ''}`);
    if (r.codeSnap) {
      lines.push('', '```', r.codeSnap, '```');
    }
    if (r.patchCode) {
      lines.push('', '**Suggested Fix Code:**', '```', r.patchCode, '```');
    }
    if (r.remediation) {
      lines.push(`- **Remediation:** ${r.remediation}`);
    }
    lines.push('');
  });
  return lines.join('\n');
}

function csvCell(v: string): string {
  const s = v.replace(/\r?\n/g, ' ');
  return `"${s.replace(/"/g, '""')}"`;
}

function renderUnifiedCsv(rows: UnifiedRow[]): string {
  const header = ['Level', 'Type', 'Source', 'RuleOrID', 'CWE', 'OWASP', 'Location', 'Line', 'Verdict', 'Title', 'CodeSnap', 'Remediation'].join(',');
  const body = rows.map((r) =>
    [
      sevMeta(r.severityLevel).label,
      r.errorType,
      SRC_LABELS[r.source],
      r.ruleOrId,
      r.cwe,
      r.owasp,
      r.location,
      r.line === null ? '' : String(r.line),
      r.verdict,
      r.title,
      r.codeSnap,
      r.remediation,
    ]
      .map(csvCell)
      .join(','),
  );
  return [header, ...body].join('\n');
}

function downloadFile(content: string, filename: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const u = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = u;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(u);
}

export function UnifiedReportPanel({
  review,
  bounty,
  codeAudit,
  lhFindings,
}: {
  review: FullReviewReport | null;
  bounty: BountyTriageReport | null;
  codeAudit: CodeAuditReport | null;
  lhFindings?: LighthouseSecurityFinding[] | null;
}) {
  const [sevFilter, setSevFilter] = useState<'all' | SevKey>('all');
  const [srcFilter, setSrcFilter] = useState<'all' | SrcKey>('all');
  const [query, setQuery] = useState('');

  const allRows = useMemo(() => buildUnifiedRows(review, bounty, codeAudit, lhFindings || null), [review, bounty, codeAudit, lhFindings]);

  const counts = useMemo(() => {
    const c: Record<SevKey, number> = {
      most_critical: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    };
    for (const r of allRows) c[r.severityLevel] += 1;
    return c;
  }, [allRows]);

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    return allRows.filter((r) => {
      if (sevFilter !== 'all' && r.severityLevel !== sevFilter) return false;
      if (srcFilter !== 'all' && r.source !== srcFilter) return false;
      if (!q) return true;
      return `${r.title} ${r.errorType} ${r.ruleOrId} ${r.cwe} ${r.location} ${r.codeSnap} ${r.verdict}`
        .toLowerCase()
        .includes(q);
    });
  }, [allRows, sevFilter, srcFilter, query]);

  const targetLabel = review?.url || codeAudit?.filename || 'sbomforge-target';
  const markdown = useMemo(() => renderUnifiedMarkdown(visible, targetLabel, counts), [visible, targetLabel, counts]);

  if (allRows.length === 0) return null;

  return (
    <section className="panel space-y-3 rounded-[6px] p-4 text-xs">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-0.5">
          <div className="inline-flex items-center gap-1.5 text-sm font-semibold text-[var(--ink)]">
            <FileText className="h-4 w-4 text-[var(--accent)]" />
            Unified Bug-Bounty &amp; Code Review Report ({allRows.length} total items)
          </div>
          <p className="text-[11px] text-[var(--ink-secondary)]">
            Every finding in one table: vulnerability level, error type, exact file/URL &amp; line, redacted code snap, triage verdict, and fix code.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <CopyButton text={markdown} label="Copy Report (MD)" />
          <button
            type="button"
            onClick={() => downloadFile(markdown, 'sbomforge-full-bounty-code-report.md', 'text/markdown;charset=utf-8')}
            className="btn-secondary inline-flex h-7 items-center gap-1 rounded-[4px] px-2.5 font-mono text-[11px]"
          >
            <Download className="h-3 w-3" /> .md
          </button>
          <button
            type="button"
            onClick={() => downloadFile(renderUnifiedCsv(visible), 'sbomforge-full-bounty-code-report.csv', 'text/csv;charset=utf-8')}
            className="btn-secondary inline-flex h-7 items-center gap-1 rounded-[4px] px-2.5 font-mono text-[11px]"
          >
            <Download className="h-3 w-3" /> .csv
          </button>
          <button
            type="button"
            onClick={() =>
              downloadFile(
                JSON.stringify({ target: targetLabel, generated_at: new Date().toISOString(), counts, items: visible }, null, 2),
                'sbomforge-full-bounty-code-report.json',
                'application/json;charset=utf-8',
              )
            }
            className="btn-secondary inline-flex h-7 items-center gap-1 rounded-[4px] px-2.5 font-mono text-[11px]"
          >
            <Download className="h-3 w-3" /> .json
          </button>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        <button
          type="button"
          onClick={() => setSevFilter('all')}
          className="rounded-[4px] border px-2 py-0.5 font-mono text-[10px] uppercase"
          style={{
            borderColor: sevFilter === 'all' ? 'var(--accent)' : 'var(--border)',
            backgroundColor: sevFilter === 'all' ? 'var(--accent-soft)' : 'var(--surface-subtle)',
            color: sevFilter === 'all' ? 'var(--accent)' : 'var(--ink-secondary)',
          }}
        >
          All ({allRows.length})
        </button>
        {SEV_META.map((m) => (
          <button
            key={m.key}
            type="button"
            onClick={() => setSevFilter(sevFilter === m.key ? 'all' : m.key)}
            className="rounded-[4px] border px-2 py-0.5 font-mono text-[10px] uppercase"
            style={{
              borderColor: sevFilter === m.key || counts[m.key] > 0 ? m.border : 'var(--border)',
              backgroundColor: sevFilter === m.key || (counts[m.key] > 0 && m.key !== 'info') ? m.bg : 'var(--surface-subtle)',
              color: sevFilter === m.key || counts[m.key] > 0 ? m.color : 'var(--ink-muted)',
              opacity: counts[m.key] === 0 && sevFilter !== m.key ? 0.65 : 1,
            }}
          >
            {m.label} ({counts[m.key]})
          </button>
        ))}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {(['all', 'live_cve', 'lighthouse', 'repo_code', 'web_finding', 'html_diag', 'pasted_code'] as const).map((sk) => {
            const cnt = sk === 'all' ? allRows.length : allRows.filter((r) => r.source === sk).length;
            if (sk !== 'all' && cnt === 0) return null;
            return (
              <button
                key={sk}
                type="button"
                onClick={() => setSrcFilter(sk)}
                className="rounded-[4px] border px-2 py-0.5 font-mono text-[10px]"
                style={{
                  borderColor: srcFilter === sk ? 'var(--accent)' : 'var(--border)',
                  backgroundColor: srcFilter === sk ? 'var(--accent-soft)' : 'var(--surface-subtle)',
                  color: srcFilter === sk ? 'var(--accent)' : 'var(--ink-secondary)',
                }}
              >
                {sk === 'all' ? 'All sources' : `${SRC_LABELS[sk]} (${cnt})`}
              </button>
            );
          })}
        </div>
        <div className="relative">
          <Search className="pointer-events-none absolute left-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--ink-muted)]" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter file, CVE, rule, code..."
            className="input h-7 w-56 rounded-[4px] pl-7 pr-2 font-mono text-[11px]"
          />
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full table-fixed divide-y divide-[var(--border)] text-left">
          <thead className="bg-[var(--surface-subtle)] font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">
            <tr>
              <th className="w-[106px] px-2.5 py-2">Level</th>
              <th className="w-[138px] px-2.5 py-2">Type / Rule</th>
              <th className="w-[19%] px-2.5 py-2">Location / Line</th>
              <th className="px-2.5 py-2">Code Snap, Title &amp; Fix</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--border)] align-top">
            {visible.length === 0 ? (
              <tr>
                <td colSpan={4} className="px-3 py-4 text-center font-mono text-[11px] text-[var(--ink-muted)]">
                  No findings match the current filter.
                </td>
              </tr>
            ) : (
              visible.map((r) => {
                const sm = sevMeta(r.severityLevel);
                return (
                  <tr key={r.id}>
                    <td className="px-2.5 py-2 space-y-1">
                      <span
                        className="inline-block rounded-[3px] border px-1.5 py-0.5 font-mono text-[9px] font-bold uppercase"
                        style={{ color: sm.color, backgroundColor: sm.bg, borderColor: sm.border }}
                      >
                        {sm.label}
                      </span>
                      <div className="font-mono text-[9px] uppercase text-[var(--ink-muted)]">{SRC_LABELS[r.source]}</div>
                    </td>
                    <td className="px-2.5 py-2 break-words [overflow-wrap:anywhere]">
                      <div className="font-medium text-[var(--ink)]">{r.errorType}</div>
                      <div className="mt-0.5 font-mono text-[9px] text-[var(--ink-muted)]">
                        {r.ruleOrId}
                        {r.cwe ? ` · ${r.cwe}` : ''}
                        {r.owasp ? ` · ${r.owasp}` : ''}
                      </div>
                    </td>
                    <td className="px-2.5 py-2 font-mono text-[10px] break-words [overflow-wrap:anywhere]">
                      <div className="text-[var(--ink-secondary)]">{r.location}</div>
                      {r.line !== null && <div className="text-[9px] text-[var(--accent)]">line {r.line}</div>}
                    </td>
                    <td className="px-2.5 py-2 space-y-1.5 break-words [overflow-wrap:anywhere]">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-medium text-[var(--ink)]">{r.title}</span>
                        <span className="font-mono text-[9px] uppercase text-[var(--ink-muted)]">
                          {r.verdict.replace(/_/g, ' ')}
                          {r.confidencePct !== null ? ` (${r.confidencePct.toFixed(0)}%)` : ''}
                        </span>
                      </div>
                      {r.codeSnap && (
                        <pre className="overflow-x-auto rounded-[4px] border border-[var(--border)] bg-[var(--surface-subtle)] p-2 font-mono text-[10px] leading-relaxed text-[var(--ink)]">
                          <code>{r.codeSnap}</code>
                        </pre>
                      )}
                      {r.patchCode && (
                        <pre className="overflow-x-auto rounded-[4px] border border-[var(--ok-border)] bg-[var(--surface)] p-2 font-mono text-[10px] leading-relaxed text-[var(--ink)]">
                          <code>{r.patchCode}</code>
                        </pre>
                      )}
                      {r.remediation && (
                        <div className="text-[10px] text-[var(--ink-secondary)]">Fix: {r.remediation}</div>
                      )}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
