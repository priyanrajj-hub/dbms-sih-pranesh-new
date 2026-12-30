import { useEffect, useState } from 'react';
import {
  CheckCircle2,
  Cpu,
  ExternalLink,
  Loader2,
  RefreshCw,
  Server,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import {
  AUTH_CHANGE_EVENT,
  ApiError,
  ensureAuthRequired,
  fetchAiCatalog,
  getApiKey,
  type AiCatalogResponse,
} from '../api';
import { AuthPrompt } from '../components/AuthPrompt';
import { CopyButton } from '../components/CopyButton';

const KIND_LABELS: Record<string, string> = {
  builtin: 'built-in',
  browser: 'browser',
  external: 'external CLI',
  threat_intel: 'threat intel',
};

export function AiHubPage() {
  const [catalog, setCatalog] = useState<AiCatalogResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [authState, setAuthState] = useState<'ok' | 'missing' | 'invalid'>('ok');
  const [tick, setTick] = useState(0);

  useEffect(() => {
    const onAuth = () => setTick((n) => n + 1);
    window.addEventListener(AUTH_CHANGE_EVENT, onAuth);
    return () => window.removeEventListener(AUTH_CHANGE_EVENT, onAuth);
  }, []);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    ensureAuthRequired()
      .then((required) => {
        if (cancelled) return null;
        if (required && !getApiKey()) {
          setCatalog(null);
          setAuthState('missing');
          return null;
        }
        setAuthState('ok');
        return fetchAiCatalog();
      })
      .then((data) => {
        if (!cancelled && data) setCatalog(data);
      })
      .catch((err) => {
        if (!cancelled) {
          if (err instanceof ApiError && err.status === 401) {
            setAuthState('invalid');
          } else {
            setError(err instanceof Error ? err.message : 'Failed to load AI catalog');
          }
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [tick]);

  if (loading && !catalog) {
    return (
      <div className="flex items-center gap-2 py-20 font-mono text-xs text-[var(--ink-muted)]">
        <Loader2 className="h-4 w-4 animate-spin" /> Loading open-source AI catalog...
      </div>
    );
  }

  if (authState !== 'ok') {
    return <AuthPrompt invalid={authState === 'invalid'} context="the AI Hub" />;
  }

  if (error || !catalog) {
    return (
      <div
        role="alert"
        className="rounded-[6px] border p-5 text-xs"
        style={{
          borderColor: 'var(--danger-border)',
          backgroundColor: 'var(--danger-soft)',
          color: 'var(--danger)',
        }}
      >
        <p className="text-sm font-semibold">Unable to load AI Hub</p>
        <p className="mt-1">{error || 'Catalog response missing.'}</p>
      </div>
    );
  }

  const activeTools = catalog.tools.filter((t) => t.available).length;

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[var(--border)] pb-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">AI Hub</h1>
          <p className="mt-1 text-[13px] text-[var(--ink-secondary)]">
            Live local open-weight models, recommended cybersecurity LLMs, defensive engine status, and private provider presets.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setTick((n) => n + 1)}
          disabled={loading}
          className="btn-secondary inline-flex h-8 items-center gap-1.5 rounded-[4px] px-3 text-xs font-medium disabled:opacity-60"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh status
        </button>
      </div>

      <div className="panel grid grid-cols-2 divide-x divide-y divide-[var(--border)] overflow-hidden rounded-[6px] lg:grid-cols-4 lg:divide-y-0">
        <div className="px-4 py-3.5">
          <div className="font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">Active provider</div>
          <div className="mt-1 flex items-center gap-2 font-mono text-sm font-semibold">
            <span
              className="h-2 w-2 rounded-full"
              style={{ backgroundColor: catalog.reachable ? 'var(--ok)' : 'var(--warn)' }}
            />
            {catalog.provider || 'unconfigured'}
          </div>
          <div className="mt-0.5 font-mono text-[10px] text-[var(--ink-muted)]">
            {catalog.reachable ? 'endpoint reachable' : catalog.base_url_configured ? 'endpoint unreachable' : 'deterministic fallback'}
          </div>
        </div>
        <div className="px-4 py-3.5">
          <div className="font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">Default model</div>
          <div className="mt-1 truncate font-mono text-sm font-semibold" title={catalog.default_model || ''}>
            {catalog.default_model || 'none'}
          </div>
          <div className="mt-0.5 font-mono text-[10px] text-[var(--ink-muted)]">server-side config only</div>
        </div>
        <div className="px-4 py-3.5">
          <div className="font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">Installed models</div>
          <div className="tabular mt-1 text-xl font-semibold">{catalog.installed_models.length}</div>
          <div className="mt-0.5 font-mono text-[10px] text-[var(--ink-muted)]">available for council &amp; chat</div>
        </div>
        <div className="px-4 py-3.5">
          <div className="font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">Security engines</div>
          <div className="tabular mt-1 text-xl font-semibold">
            {activeTools}/{catalog.tools.length}
          </div>
          <div className="mt-0.5 font-mono text-[10px] text-[var(--ink-muted)]">built-in + threat intel + CLI</div>
        </div>
      </div>

      <section className="space-y-3">
        <div className="flex items-center gap-2">
          <Cpu className="h-4 w-4 text-[var(--accent)]" aria-hidden="true" />
          <h2 className="text-[15px] font-semibold tracking-tight">Installed local models</h2>
        </div>
        <div className="panel overflow-x-auto rounded-[6px]">
          <table className="min-w-full divide-y divide-[var(--border)] text-left text-xs">
            <thead className="bg-[var(--surface-subtle)] font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">
              <tr>
                <th className="px-4 py-2.5 font-medium">Model</th>
                <th className="px-3 py-2.5 font-medium">Family</th>
                <th className="px-3 py-2.5 font-medium">Params</th>
                <th className="px-3 py-2.5 font-medium">Quant</th>
                <th className="px-3 py-2.5 font-medium">Disk</th>
                <th className="px-3 py-2.5 font-medium">Context</th>
                <th className="px-3 py-2.5 font-medium">Capabilities</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border)]">
              {catalog.installed_models.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-[var(--ink-muted)]">
                    No models detected on the configured endpoint. Start Ollama or set <code className="font-mono">SBOMFORGE_AI_*</code> in <code className="font-mono">.env</code>.
                  </td>
                </tr>
              ) : (
                catalog.installed_models.map((m) => (
                  <tr key={m.name} className="hover:bg-[var(--surface-subtle)]/60">
                    <td className="px-4 py-2.5 font-mono font-medium text-[var(--ink)]">{m.name}</td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-[var(--ink-secondary)]">{m.family || '—'}</td>
                    <td className="tabular px-3 py-2.5 font-mono text-[11px] text-[var(--ink-secondary)]">{m.parameter_size || '—'}</td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-[var(--ink-muted)]">{m.quantization || '—'}</td>
                    <td className="tabular px-3 py-2.5 font-mono text-[11px] text-[var(--ink-secondary)]">
                      {m.size_gb != null ? `${m.size_gb.toFixed(2)} GB` : '—'}
                    </td>
                    <td className="tabular px-3 py-2.5 font-mono text-[11px] text-[var(--ink-muted)]">
                      {m.context_length != null ? `${Math.round(m.context_length / 1024)}k` : '—'}
                    </td>
                    <td className="px-3 py-2.5">
                      <div className="flex flex-wrap gap-1">
                        {m.capabilities.length > 0 ? (
                          m.capabilities.map((cap) => (
                            <span
                              key={cap}
                              className="rounded-[3px] border border-[var(--border)] bg-[var(--surface-subtle)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--ink-secondary)]"
                            >
                              {cap}
                            </span>
                          ))
                        ) : (
                          <span className="font-mono text-[10px] text-[var(--ink-muted)]">text</span>
                        )}
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      <section className="space-y-3">
        <div className="flex items-center gap-2">
          <ShieldCheck className="h-4 w-4 text-[var(--accent)]" aria-hidden="true" />
          <h2 className="text-[15px] font-semibold tracking-tight">Defensive analysis engine matrix</h2>
        </div>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {catalog.tools.map((t) => (
            <div key={t.name} className="panel flex flex-col justify-between gap-2 rounded-[6px] p-3.5 text-xs">
              <div className="flex items-start justify-between gap-2">
                <div className="font-medium text-[var(--ink)]">{t.name}</div>
                {t.available ? (
                  <CheckCircle2 className="h-4 w-4 shrink-0" style={{ color: 'var(--ok)' }} aria-label="Available" />
                ) : (
                  <XCircle className="h-4 w-4 shrink-0 text-[var(--ink-muted)]" aria-label="Unavailable" />
                )}
              </div>
              <div className="text-[11px] text-[var(--ink-secondary)]">{t.detail}</div>
              <div className="flex items-center justify-between pt-1 font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">
                <span>{KIND_LABELS[t.kind] || t.kind}</span>
                <span style={{ color: t.available ? 'var(--ok)' : 'var(--ink-muted)' }}>
                  {t.available ? 'active' : 'not detected'}
                </span>
              </div>
            </div>
          ))}
        </div>
      </section>

      <section className="space-y-3">
        <div className="space-y-0.5">
          <h2 className="text-[15px] font-semibold tracking-tight">Open-source cybersecurity LLM directory</h2>
          <p className="text-xs text-[var(--ink-secondary)]">
            Defensive open-weight models compatible with Ollama, LM Studio, or vLLM. Exact pull tags are shown only for verified official library entries.
          </p>
        </div>
        <div className="panel space-y-2 rounded-[6px] p-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-semibold text-[var(--ink)]">
              Cisco Foundation-Sec-8B-Reasoning (local Ollama GGUF setup)
            </span>
            <span
              className="rounded-[3px] border px-1.5 py-0.5 font-mono text-[10px] uppercase"
              style={
                catalog.cisco_models_detected
                  ? { color: 'var(--ok)', borderColor: 'var(--ok-border)', backgroundColor: 'var(--ok-soft)' }
                  : { color: 'var(--ink-muted)', borderColor: 'var(--border)', backgroundColor: 'var(--surface-subtle)' }
              }
            >
              {catalog.cisco_models_detected ? 'installed locally' : 'not installed'}
            </span>
          </div>
          <p className="text-[11px] text-[var(--ink-secondary)]">
            Download a GGUF from <code className="font-mono">fdtn-ai/Foundation-Sec-8B-Reasoning</code> on Hugging Face, then create the local Ollama model (SBOMForge automatically prioritizes any installed <code className="font-mono">foundation-sec</code> model in Full Review):
          </p>
          <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-[var(--border)] bg-[var(--surface-subtle)] p-2.5">
            <pre className="overflow-x-auto font-mono text-[10px] leading-relaxed text-[var(--ink)]">{`# Modelfile\nFROM ./Foundation-Sec-8B-Reasoning-Q4_K_M.gguf\nPARAMETER stop "<|eot_id|>"\n# then run:\nollama create foundation-sec-reasoning -f Modelfile`}</pre>
            <CopyButton
              text={`FROM ./Foundation-Sec-8B-Reasoning-Q4_K_M.gguf\nPARAMETER stop "<|eot_id|>"`}
              label="Copy Modelfile"
            />
          </div>
        </div>
        <div className="grid gap-3 md:grid-cols-2">
          {catalog.recommended_models.map((rm) => (
            <div key={rm.name} className="panel flex flex-col justify-between gap-3 rounded-[6px] p-4 text-xs">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-[var(--ink)]">{rm.name}</span>
                  <span className="rounded-[3px] border border-[var(--border)] bg-[var(--surface-subtle)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--ink-secondary)]">
                    {rm.license}
                  </span>
                </div>
                <div className="font-mono text-[10px] text-[var(--ink-muted)]">{rm.family}</div>
                <p className="pt-1 text-[var(--ink-secondary)]">{rm.best_for}</p>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--border)] pt-2.5">
                {rm.pull_cmd ? (
                  <div className="flex min-w-0 items-center gap-2">
                    <code className="truncate rounded bg-[var(--surface-subtle)] px-2 py-1 font-mono text-[11px] text-[var(--ink)]">
                      {rm.pull_cmd}
                    </code>
                    <CopyButton text={rm.pull_cmd} label="Copy" />
                  </div>
                ) : (
                  <span className="font-mono text-[10px] text-[var(--ink-muted)]">Check source registry for current tag</span>
                )}
                <a
                  href={rm.source_url}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 font-mono text-[11px] text-[var(--accent)] hover:underline"
                >
                  Source <ExternalLink className="h-3 w-3" />
                </a>
              </div>
            </div>
          ))}
        </div>
      </section>

      <section className="space-y-3">
        <div className="flex items-center gap-2">
          <Server className="h-4 w-4 text-[var(--accent)]" aria-hidden="true" />
          <h2 className="text-[15px] font-semibold tracking-tight">Open-weight provider presets (.env)</h2>
        </div>
        <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
          {catalog.provider_presets.map((p) => {
            const envBlock = `SBOMFORGE_AI_PROVIDER=${p.id}\nSBOMFORGE_AI_URL=${p.default_url}\nSBOMFORGE_AI_MODEL=${p.example_model}`;
            return (
              <div key={p.id} className="panel flex flex-col justify-between gap-3 rounded-[6px] p-3.5 text-xs">
                <div className="space-y-1">
                  <div className="font-medium text-[var(--ink)]">{p.name}</div>
                  <div className="font-mono text-[10px] text-[var(--ink-muted)]">{p.auth}</div>
                </div>
                <pre className="overflow-x-auto rounded border border-[var(--border)] bg-[var(--surface-subtle)] p-2.5 font-mono text-[10px] leading-relaxed text-[var(--ink)]">
                  {envBlock}
                </pre>
                <div className="flex justify-end">
                  <CopyButton text={envBlock} label="Copy .env" />
                </div>
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
}
