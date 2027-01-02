import { useId, useState, type FormEvent } from 'react';
import { Code2, Loader2, Sparkles } from 'lucide-react';
import {
  draftFindingPatch,
  runCodeAudit,
  type CodeAuditReport,
  type CodeFindingSummary,
  type PatchDraft,
} from '../api';
import { CopyButton } from './CopyButton';

const LANGUAGES = [
  { value: 'auto', label: 'Auto-detect' },
  { value: 'python', label: 'Python' },
  { value: 'javascript', label: 'JavaScript' },
  { value: 'typescript', label: 'TypeScript' },
  { value: 'java', label: 'Java' },
  { value: 'go', label: 'Go' },
  { value: 'php', label: 'PHP' },
  { value: 'ruby', label: 'Ruby' },
  { value: 'rust', label: 'Rust' },
  { value: 'csharp', label: 'C#' },
  { value: 'cpp', label: 'C / C++' },
  { value: 'html', label: 'HTML' },
  { value: 'json', label: 'JSON' },
  { value: 'yaml', label: 'YAML' },
  { value: 'dockerfile', label: 'Dockerfile' },
  { value: 'nginx', label: 'Nginx' },
  { value: 'sql', label: 'SQL' },
];

function sevBadgeStyle(sev: string): { color: string; bg: string; border: string } {
  const s = sev.toLowerCase();
  if (s === 'critical') return { color: '#fecaca', bg: '#7f1d1d', border: '#991b1b' };
  if (s === 'high') return { color: '#fed7aa', bg: '#9a3412', border: '#c2410c' };
  if (s === 'medium') return { color: 'var(--warn)', bg: 'var(--warn-soft)', border: 'var(--warn-border)' };
  return { color: 'var(--accent)', bg: 'var(--accent-soft)', border: 'var(--border-strong)' };
}

export function CodeInspectorPanel({
  selectedModel,
  availableModels,
  onReport,
}: {
  selectedModel?: string;
  availableModels: string[];
  onReport?: (report: CodeAuditReport) => void;
}) {
  const idPrefix = useId();
  const langId = `${idPrefix}-lang`;
  const fileId = `${idPrefix}-file`;
  const modelId = `${idPrefix}-model`;
  const codeId = `${idPrefix}-code`;

  const [open, setOpen] = useState(true);
  const [language, setLanguage] = useState('auto');
  const [filename, setFilename] = useState('');
  const [code, setCode] = useState('');
  const [runAi, setRunAi] = useState(false);
  const [model, setModel] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [report, setReport] = useState<CodeAuditReport | null>(null);

  const activeModel = model || selectedModel || availableModels[0] || '';

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (!code.trim()) {
      setErr('Paste source code to analyze.');
      return;
    }
    setBusy(true);
    setErr(null);
    try {
      const res = await runCodeAudit({
        code,
        filename: filename.trim() || undefined,
        language,
        run_ai: runAi,
        model: runAi && activeModel ? activeModel : undefined,
      });
      setReport(res);
      onReport?.(res);
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : 'Code audit failed');
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel space-y-3 rounded-[6px] p-4 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="space-y-0.5">
          <div className="inline-flex items-center gap-1.5 text-sm font-semibold text-[var(--ink)]">
            <Code2 className="h-4 w-4 text-[var(--accent)]" />
            Code &amp; Error Inspector (Find Bugs With Code + Fix Code)
          </div>
          <p className="text-[11px] text-[var(--ink-secondary)]">
            Paste Python, JS/TS, Java, Go, PHP, Rust, C/C++, HTML, JSON, YAML, Dockerfile, or Nginx config. Static syntax &amp; SAST inspection only — submitted code is never executed.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setOpen((v) => !v)}
          className="btn-secondary h-7 rounded-[4px] px-2.5 font-mono text-[10px] uppercase tracking-wider"
        >
          {open ? 'Collapse' : 'Expand'}
        </button>
      </div>

      {open && (
        <form onSubmit={onSubmit} className="space-y-3">
          <div className="grid gap-2.5 sm:grid-cols-3">
            <div>
              <label htmlFor={langId} className="mb-1 block font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">Language</label>
              <select
                id={langId}
                value={language}
                onChange={(e) => setLanguage(e.target.value)}
                className="input h-8 w-full truncate rounded-[4px] px-2.5 py-0 font-mono text-[11px]"
              >
                {LANGUAGES.map((l) => (
                  <option key={l.value} value={l.value}>{l.label}</option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor={fileId} className="mb-1 block font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">Filename (Optional)</label>
              <input
                id={fileId}
                type="text"
                value={filename}
                onChange={(e) => setFilename(e.target.value)}
                placeholder="app.py / routes.js / config.json"
                className="input h-8 w-full rounded-[4px] px-2.5 font-mono text-[11px]"
              />
            </div>
            <div>
              <label htmlFor={modelId} className="mb-1 block font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">AI Model (Optional)</label>
              <select
                id={modelId}
                value={activeModel}
                onChange={(e) => setModel(e.target.value)}
                disabled={availableModels.length === 0}
                className="input h-8 w-full truncate rounded-[4px] px-2.5 py-0 font-mono text-[11px] disabled:opacity-60"
              >
                {availableModels.length === 0 ? (
                  <option value="">No local model</option>
                ) : (
                  availableModels.map((m) => (
                    <option key={m} value={m}>{m}</option>
                  ))
                )}
              </select>
            </div>
          </div>

          <label htmlFor={codeId} className="sr-only">Source code to analyze</label>
          <textarea
            id={codeId}
            value={code}
            onChange={(e) => setCode(e.target.value)}
            rows={7}
            spellCheck={false}
            placeholder="Paste code snippet here (e.g. Python, JS/TS, JSON, YAML, SQL, Dockerfile)..."
            className="input w-full rounded-[4px] p-3 font-mono text-[11px] leading-relaxed"
          />

          <div className="flex flex-wrap items-center justify-between gap-2">
            <label className="inline-flex cursor-pointer items-center gap-2 text-[11px] text-[var(--ink-secondary)]">
              <input
                type="checkbox"
                checked={runAi}
                onChange={(e) => setRunAi(e.target.checked)}
                disabled={availableModels.length === 0}
              />
              <Sparkles className="h-3.5 w-3.5 text-[var(--accent)]" />
              Also run open-weight AI bug review &amp; generate fixed code
            </label>
            <button
              type="submit"
              disabled={busy}
              className="btn-primary inline-flex h-8 items-center gap-1.5 rounded-[4px] px-4 text-xs font-medium disabled:opacity-60"
            >
              {busy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              {busy ? 'Analyzing code...' : 'Analyze code'}
            </button>
          </div>

          {err && (
            <div role="alert" className="rounded-[4px] border px-3 py-2 text-xs" style={{ borderColor: 'var(--danger-border)', backgroundColor: 'var(--danger-soft)', color: 'var(--danger)' }}>
              {err}
            </div>
          )}

          {report && (
            <div className="space-y-3 border-t border-[var(--border)] pt-3">
              <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
                <span className="text-[var(--ink)]">
                  <strong>{report.filename}</strong> ({report.language} · {report.line_count} lines)
                </span>
                <span className="text-[var(--ink-secondary)]">
                  <span style={{ color: 'var(--danger)' }}>{report.severity_counts.critical || 0} critical</span> ·{' '}
                  <span style={{ color: '#fb923c' }}>{report.severity_counts.high || 0} high</span> ·{' '}
                  <span style={{ color: 'var(--warn)' }}>{report.severity_counts.medium || 0} medium</span> ·{' '}
                  <span>{report.severity_counts.low || 0} low</span>
                </span>
              </div>
              {report.errors.length > 0 && (
                <div className="font-mono text-[10px]" style={{ color: 'var(--warn)' }}>
                  AI warnings: {report.errors.join(' · ')}
                </div>
              )}
              {report.findings.length === 0 ? (
                <div className="rounded-[4px] border border-[var(--ok-border)] bg-[var(--ok-soft)] px-3 py-2 font-mono text-[11px]" style={{ color: 'var(--ok)' }}>
                  No syntax errors or static security issues detected in {report.filename}.
                </div>
              ) : (
                <div className="space-y-2.5">
                  {report.findings.map((f) => {
                    const st = sevBadgeStyle(f.severity);
                    return (
                      <div key={f.id} className="space-y-2 rounded-[5px] border border-[var(--border)] bg-[var(--surface-subtle)] p-3">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <span
                              className="rounded-[3px] border px-1.5 py-0.5 font-mono text-[9px] font-bold uppercase"
                              style={{ color: st.color, backgroundColor: st.bg, borderColor: st.border }}
                            >
                              {f.severity}
                            </span>
                            <span className="font-mono text-[10px] uppercase text-[var(--ink-muted)]">
                              {f.category} · {f.rule_id} · line {f.line ?? '?'}
                              {f.cwe ? ` · ${f.cwe}` : ''}
                              {f.source === 'ai' ? ' · AI' : ''}
                            </span>
                          </div>
                          <span className="font-mono text-[10px] text-[var(--ink-muted)]">{f.verification || f.source}</span>
                        </div>
                        <div className="font-medium text-[var(--ink)]">{f.title}</div>
                        {f.description && <p className="text-[11px] text-[var(--ink-secondary)]">{f.description}</p>}
                        {f.code_excerpt && (
                          <div className="space-y-1">
                            <div className="font-mono text-[9px] uppercase tracking-wider text-[var(--ink-muted)]">Found Code (redacted)</div>
                            <pre className="overflow-x-auto rounded-[4px] border border-[var(--border)] bg-[var(--surface)] p-2.5 font-mono text-[10px] leading-relaxed text-[var(--ink)]">
                              <code>{f.code_excerpt}</code>
                            </pre>
                          </div>
                        )}
                        {f.patch_code && (
                          <div className="space-y-1">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono text-[9px] uppercase tracking-wider" style={{ color: 'var(--ok)' }}>Suggested Fix Code</span>
                              <CopyButton text={f.patch_code} label="Copy fix" />
                            </div>
                            <pre className="overflow-x-auto rounded-[4px] border border-[var(--ok-border)] bg-[var(--surface)] p-2.5 font-mono text-[10px] leading-relaxed text-[var(--ink)]">
                              <code>{f.patch_code}</code>
                            </pre>
                          </div>
                        )}
                        {f.remediation && (
                          <div className="text-[10px] text-[var(--ink-secondary)]">
                            <strong>Fix note:</strong> {f.remediation}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}

              {report.fixed_full_code && (
                <div className="space-y-1.5 rounded-[5px] border border-[var(--ok-border)] bg-[var(--surface-subtle)] p-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[10px] font-semibold uppercase tracking-wider" style={{ color: 'var(--ok)' }}>
                      AI Suggested Fixed Snippet ({report.models_used.join(', ')})
                    </span>
                    <CopyButton text={report.fixed_full_code} label="Copy fixed code" />
                  </div>
                  <pre className="max-h-72 overflow-auto rounded-[4px] border border-[var(--border)] bg-[var(--surface)] p-2.5 font-mono text-[10px] leading-relaxed text-[var(--ink)]">
                    <code>{report.fixed_full_code}</code>
                  </pre>
                </div>
              )}
            </div>
          )}
        </form>
      )}
    </section>
  );
}

export function RepoCodeFindingsSection({
  findings,
  scanId,
  selectedModel,
}: {
  findings: CodeFindingSummary[];
  scanId?: string | null;
  selectedModel?: string;
}) {
  const [sevFilter, setSevFilter] = useState('all');
  const [catFilter, setCatFilter] = useState('all');
  const [patches, setPatches] = useState<Record<string, PatchDraft>>({});
  const [busyId, setBusyId] = useState<string | null>(null);
  const [patchErr, setPatchErr] = useState<string | null>(null);

  if (!findings || findings.length === 0) return null;

  const categories = Array.from(new Set(findings.map((f) => f.category))).sort();
  const visible = findings.filter(
    (f) =>
      (sevFilter === 'all' || f.severity.toLowerCase() === sevFilter) &&
      (catFilter === 'all' || f.category === catFilter)
  );

  return (
    <section className="panel space-y-3 rounded-[6px] p-4 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="inline-flex items-center gap-1.5 text-sm font-semibold text-[var(--ink)]">
          <Code2 className="h-4 w-4 text-[var(--accent)]" />
          Repository Code Errors, Findings &amp; Fix Code ({findings.length})
        </div>
        <span className="font-mono text-[10px] text-[var(--ink-muted)]">
          Exact file:line · redacted code snippet · one-click AI fix patch
        </span>
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        {['all', 'critical', 'high', 'medium', 'low'].map((s) => (
          <button
            key={s}
            type="button"
            onClick={() => setSevFilter(s)}
            className="rounded-[4px] border px-2 py-0.5 font-mono text-[10px] uppercase"
            style={{
              borderColor: sevFilter === s ? 'var(--accent)' : 'var(--border)',
              backgroundColor: sevFilter === s ? 'var(--accent-soft)' : 'var(--surface-subtle)',
              color: sevFilter === s ? 'var(--accent)' : 'var(--ink-secondary)',
            }}
          >
            {s}
          </button>
        ))}
        <span className="mx-1 text-[var(--border-strong)]">|</span>
        {['all', ...categories].map((c) => (
          <button
            key={c}
            type="button"
            onClick={() => setCatFilter(c)}
            className="rounded-[4px] border px-2 py-0.5 font-mono text-[10px] uppercase"
            style={{
              borderColor: catFilter === c ? 'var(--accent)' : 'var(--border)',
              backgroundColor: catFilter === c ? 'var(--accent-soft)' : 'var(--surface-subtle)',
              color: catFilter === c ? 'var(--accent)' : 'var(--ink-secondary)',
            }}
          >
            {c}
          </button>
        ))}
      </div>

      {patchErr && (
        <div role="alert" className="rounded-[4px] border px-3 py-2 text-xs" style={{ borderColor: 'var(--danger-border)', backgroundColor: 'var(--danger-soft)', color: 'var(--danger)' }}>
          {patchErr}
        </div>
      )}

      <div className="space-y-2.5">
        {visible.length === 0 ? (
          <p className="py-3 text-center font-mono text-[11px] text-[var(--ink-muted)]">No code findings match this filter.</p>
        ) : (
          visible.slice(0, 20).map((f) => {
            const st = sevBadgeStyle(f.severity);
            const patch = patches[f.id];
            return (
              <div key={f.id} className="space-y-2 rounded-[5px] border border-[var(--border)] bg-[var(--surface-subtle)] p-3">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className="rounded-[3px] border px-1.5 py-0.5 font-mono text-[9px] font-bold uppercase"
                        style={{ color: st.color, backgroundColor: st.bg, borderColor: st.border }}
                      >
                        {f.severity}
                      </span>
                      <span className="font-mono text-[10px] text-[var(--ink)]">
                        {f.file}{f.line ? `:${f.line}` : ''}
                      </span>
                      <span className="font-mono text-[10px] text-[var(--ink-muted)]">
                        {f.category} · {f.rule_id}{f.cwe ? ` · ${f.cwe}` : ''}
                      </span>
                    </div>
                    <div className="font-medium text-[var(--ink)]">{f.title}</div>
                  </div>
                  {scanId && (
                    <button
                      type="button"
                      disabled={busyId === f.id}
                      onClick={async () => {
                        setBusyId(f.id);
                        setPatchErr(null);
                        try {
                          const p = await draftFindingPatch(scanId, f.id, selectedModel || undefined);
                          setPatches((prev) => ({ ...prev, [f.id]: p }));
                        } catch (ex) {
                          setPatchErr(ex instanceof Error ? ex.message : 'Failed to generate fix code');
                        } finally {
                          setBusyId(null);
                        }
                      }}
                      className="btn-secondary inline-flex h-7 shrink-0 items-center gap-1 rounded-[4px] px-2.5 font-mono text-[10px] disabled:opacity-60"
                    >
                      {busyId === f.id && <Loader2 className="h-3 w-3 animate-spin" />}
                      {patch ? 'Regenerate fix' : 'Generate fix code'}
                    </button>
                  )}
                </div>

                {(f.code_excerpt || f.snippet) && (
                  <pre className="overflow-x-auto rounded-[4px] border border-[var(--border)] bg-[var(--surface)] p-2 font-mono text-[10px] leading-relaxed text-[var(--ink)]">
                    <code>{f.code_excerpt || f.snippet}</code>
                  </pre>
                )}
                {f.data_flow && (
                  <div className="font-mono text-[10px] text-[var(--ink-muted)]">Data flow: {f.data_flow}</div>
                )}
                {(patch?.patch_code || f.patch_suggestion) && (
                  <div className="space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[9px] uppercase tracking-wider" style={{ color: 'var(--ok)' }}>
                        {patch ? `Suggested Fix Code (${patch.model})` : 'Suggested Fix Code'}
                      </span>
                      <CopyButton text={patch?.patch_code || f.patch_suggestion} label="Copy fix" />
                    </div>
                    <pre className="overflow-x-auto rounded-[4px] border border-[var(--ok-border)] bg-[var(--surface)] p-2 font-mono text-[10px] leading-relaxed text-[var(--ink)]">
                      <code>{patch?.patch_code || f.patch_suggestion}</code>
                    </pre>
                    {patch?.verification_steps && patch.verification_steps.length > 0 && (
                      <div className="text-[10px] text-[var(--ink-secondary)]">
                        Verify: {patch.verification_steps.join(' · ')}
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </section>
  );
}
