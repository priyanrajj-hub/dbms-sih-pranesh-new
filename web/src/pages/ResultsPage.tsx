import { useEffect, useMemo, useRef, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowLeft,
  ChevronDown,
  Download,
  ExternalLink,
  Loader2,
  Search,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import {
  AUTH_CHANGE_EVENT,
  ApiError,
  downloadSbom,
  draftFindingPatch,
  ensureAuthRequired,
  fetchAiModels,
  getApiKey,
  getScan,
  runAiConsensus,
  runAiTriage,
  sendScanChat,
  type AITriageReport,
  type ChatMessage,
  type ComponentItem,
  type ConsensusReport,
  type PatchDraft,
  type ScanResult,
  type VulnerabilityFinding,
} from '../api';
import { AuthPrompt } from '../components/AuthPrompt';
import { CopyButton } from '../components/CopyButton';
import { DependencyGraph } from '../components/DependencyGraph';
import { ScanInsights } from '../components/ScanInsights';

const ORIGIN_META: Record<string, { label: string; color: string; bg: string; border: string }> = {
  first_party: { label: 'first-party', color: 'var(--ok)', bg: 'var(--ok-soft)', border: 'var(--ok-border)' },
  third_party: { label: 'third-party', color: 'var(--ink-secondary)', bg: 'var(--surface-subtle)', border: 'var(--border)' },
  vendored: { label: 'vendored', color: 'var(--warn)', bg: 'var(--warn-soft)', border: 'var(--warn-border)' },
  unmanaged: { label: 'unmanaged', color: 'var(--danger)', bg: 'var(--danger-soft)', border: 'var(--danger-border)' },
};

const SEV_STYLE: Record<string, { bg: string; color: string; border: string }> = {
  critical: { bg: '#991b1b', color: '#ffffff', border: '#991b1b' },
  high: { bg: '#c2410c', color: '#ffffff', border: '#c2410c' },
  medium: { bg: 'var(--warn-soft)', color: 'var(--warn)', border: 'var(--warn-border)' },
  low: { bg: 'var(--accent-soft)', color: 'var(--accent)', border: 'var(--border-strong)' },
  unknown: { bg: 'var(--surface-subtle)', color: 'var(--ink-secondary)', border: 'var(--border)' },
};

const EXPORT_GROUPS = [
  {
    group: 'CycloneDX',
    items: [
      { fmt: 'cyclonedx-json', ext: 'cdx.json', label: 'CycloneDX 1.7 JSON' },
      { fmt: 'cyclonedx-xml', ext: 'cdx.xml', label: 'CycloneDX 1.7 XML' },
      { fmt: 'cyclonedx-1.6-json', ext: '1.6.cdx.json', label: 'CycloneDX 1.6 JSON' },
    ],
  },
  {
    group: 'SPDX',
    items: [
      { fmt: 'spdx-json', ext: 'spdx.json', label: 'SPDX 2.3 JSON' },
      { fmt: 'spdx-tv', ext: 'spdx', label: 'SPDX 2.3 Tag-Value' },
    ],
  },
  {
    group: 'Reports & VEX',
    items: [
      { fmt: 'vex-json', ext: 'vex.json', label: 'VDR/VEX JSON' },
      { fmt: 'sarif', ext: 'sarif.json', label: 'SARIF 2.1.0 JSON' },
      { fmt: 'disclosure-md', ext: 'disclosure.md', label: 'Disclosure report (MD)' },
      { fmt: 'csv', ext: 'csv', label: 'CSV inventory' },
      { fmt: 'html', ext: 'html', label: 'HTML report (offline)' },
    ],
  },
];

export function ResultsPage() {
  const { id } = useParams<{ id: string }>();
  const [scan, setScan] = useState<ScanResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [authState, setAuthState] = useState<'ok' | 'missing' | 'invalid'>('ok');
  const [authTick, setAuthTick] = useState(0);
  const [dlError, setDlError] = useState<string | null>(null);
  const [exportOpen, setExportOpen] = useState(false);
  const exportRef = useRef<HTMLDivElement | null>(null);

  const [query, setQuery] = useState('');
  const [originFilter, setOriginFilter] = useState('all');
  const [directFilter, setDirectFilter] = useState('all');
  const [ecoFilter, setEcoFilter] = useState('all');
  const [vulnFilter, setVulnFilter] = useState('all');
  const [selected, setSelected] = useState<ComponentItem | null>(null);
  const [tab, setTab] = useState<'table' | 'graph' | 'vulns' | 'security' | 'intel' | 'triage'>('table');
  const [vulnSeverityFilter, setVulnSeverityFilter] = useState('all');
  const [secCategoryFilter, setSecCategoryFilter] = useState('all');
  const [triageLoading, setTriageLoading] = useState(false);
  const [triageErr, setTriageErr] = useState<string | null>(null);
  const [triageReport, setTriageReport] = useState<AITriageReport | null>(null);
  const [aiModels, setAiModels] = useState<string[]>([]);
  const [selectedAiModel, setSelectedAiModel] = useState('');
  const [councilModels, setCouncilModels] = useState<string[]>([]);
  const [councilLoading, setCouncilLoading] = useState(false);
  const [councilErr, setCouncilErr] = useState<string | null>(null);
  const [councilReport, setCouncilReport] = useState<ConsensusReport | null>(null);
  const [chatHistory, setChatHistory] = useState<ChatMessage[]>([]);
  const [chatInput, setChatInput] = useState('');
  const [chatLoading, setChatLoading] = useState(false);
  const [chatMeta, setChatMeta] = useState<string | null>(null);
  const [chatErr, setChatErr] = useState<string | null>(null);
  const [patchDrafts, setPatchDrafts] = useState<Record<string, PatchDraft>>({});
  const [patchLoadingId, setPatchLoadingId] = useState<string | null>(null);
  const [patchErr, setPatchErr] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    ensureAuthRequired()
      .then((required) => {
        if (cancelled || (required && !getApiKey())) return null;
        return fetchAiModels();
      })
      .then((m) => {
        if (!cancelled && m) {
          const list = m.models || [];
          setAiModels(list);
          if (m.default_model) setSelectedAiModel(m.default_model);
          setCouncilModels((prev) => (prev.length > 0 ? prev : list.slice(0, 2)));
        }
      })
      .catch(() => {
        // leave empty
      });
    return () => {
      cancelled = true;
    };
  }, [authTick]);

  useEffect(() => {
    const onAuth = () => setAuthTick((n) => n + 1);
    window.addEventListener(AUTH_CHANGE_EVENT, onAuth);
    return () => window.removeEventListener(AUTH_CHANGE_EVENT, onAuth);
  }, []);

  useEffect(() => {
    if (!id) return;
    let cancelled = false;
    setLoading(true);
    setError(null);
    ensureAuthRequired()
      .then((required) => {
        if (cancelled) return null;
        if (required && !getApiKey()) {
          setScan(null);
          setAuthState('missing');
          return null;
        }
        setAuthState('ok');
        return getScan(id);
      })
      .then((res) => {
        if (!cancelled && res) {
          setScan(res);
          setTriageReport(res.ai_triage || null);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          if (err instanceof ApiError && err.status === 401) {
            setAuthState('invalid');
          } else {
            setError(err instanceof Error ? err.message : 'Failed to load scan');
          }
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [id, authTick]);

  useEffect(() => {
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') {
        setExportOpen(false);
        setSelected(null);
      }
    };
    const onClick = (ev: MouseEvent) => {
      if (exportRef.current && !exportRef.current.contains(ev.target as Node)) {
        setExportOpen(false);
      }
    };
    window.addEventListener('keydown', onKey);
    window.addEventListener('mousedown', onClick);
    return () => {
      window.removeEventListener('keydown', onKey);
      window.removeEventListener('mousedown', onClick);
    };
  }, []);

  const findingsByKey = useMemo(() => {
    const rank: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 };
    const map = new Map<string, VulnerabilityFinding[]>();
    if (!scan) return map;
    for (const f of scan.vulnerabilities.findings) {
      const arr = map.get(f.component_key) || [];
      arr.push(f);
      map.set(f.component_key, arr);
    }
    for (const arr of map.values()) {
      arr.sort((a, b) => (rank[b.severity] ?? 0) - (rank[a.severity] ?? 0));
    }
    return map;
  }, [scan]);

  const filtered = useMemo(() => {
    if (!scan) return [];
    const q = query.trim().toLowerCase();
    return scan.components.filter((c) => {
      if (originFilter !== 'all' && c.origin !== originFilter) return false;
      if (directFilter === 'direct' && c.is_direct !== true) return false;
      if (directFilter === 'transitive' && c.is_direct !== false) return false;
      if (ecoFilter !== 'all' && c.ecosystem !== ecoFilter) return false;
      const vs = scan.vulnerabilities.component_status[c.key] || 'not_checked';
      if (vulnFilter !== 'all' && vs !== vulnFilter) return false;
      if (q) {
        const hay = `${c.namespace || ''}/${c.name} ${c.version || ''} ${c.purl || ''} ${c.licenses.join(' ')} ${c.evidence.map((e) => `${e.file} ${e.method}`).join(' ')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [scan, query, originFilter, directFilter, ecoFilter, vulnFilter]);

  const sortedFindings = useMemo(() => {
    const rank: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 };
    if (!scan) return [];
    return [...scan.vulnerabilities.findings]
      .filter((f) => vulnSeverityFilter === 'all' || f.severity === vulnSeverityFilter)
      .sort((a, b) => (rank[b.severity] ?? 0) - (rank[a.severity] ?? 0));
  }, [scan, vulnSeverityFilter]);

  const securityFindings = useMemo(() => {
    const list = scan?.security?.findings || [];
    if (secCategoryFilter === 'all') return list;
    return list.filter((f) => f.category === secCategoryFilter);
  }, [scan, secCategoryFilter]);

  const handleRunTriage = async () => {
    if (!id) return;
    setTriageLoading(true);
    setTriageErr(null);
    try {
      const rep = await runAiTriage(id, selectedAiModel || undefined);
      setTriageReport(rep);
    } catch (err) {
      setTriageErr(err instanceof Error ? err.message : 'AI triage failed');
    } finally {
      setTriageLoading(false);
    }
  };

  const toggleCouncilModel = (mdl: string) => {
    setCouncilModels((prev) => {
      if (prev.includes(mdl)) return prev.filter((x) => x !== mdl);
      if (prev.length >= 3) return prev;
      return [...prev, mdl];
    });
  };

  const handleRunCouncil = async () => {
    if (!id || councilModels.length === 0) return;
    setCouncilLoading(true);
    setCouncilErr(null);
    try {
      const rep = await runAiConsensus(id, councilModels);
      setCouncilReport(rep);
    } catch (err) {
      setCouncilErr(err instanceof Error ? err.message : 'Consensus council failed');
    } finally {
      setCouncilLoading(false);
    }
  };

  const handleSendChat = async (promptText?: string) => {
    if (!id) return;
    const text = (promptText ?? chatInput).trim();
    if (!text) return;
    const nextMsgs: ChatMessage[] = [...chatHistory, { role: 'user', content: text }];
    setChatHistory(nextMsgs);
    if (!promptText) setChatInput('');
    setChatLoading(true);
    setChatErr(null);
    try {
      const reply = await sendScanChat(id, nextMsgs, selectedAiModel || undefined);
      setChatHistory([...nextMsgs, { role: 'assistant', content: reply.reply }]);
      setChatMeta(`${reply.provider}/${reply.model}`);
    } catch (err) {
      setChatErr(err instanceof Error ? err.message : 'Chat failed');
    } finally {
      setChatLoading(false);
    }
  };

  const handleDraftPatch = async (findingId: string) => {
    if (!id) return;
    setPatchLoadingId(findingId);
    setPatchErr(null);
    try {
      const draft = await draftFindingPatch(id, findingId, selectedAiModel || undefined);
      setPatchDrafts((prev) => ({ ...prev, [findingId]: draft }));
    } catch (err) {
      setPatchErr(err instanceof Error ? err.message : 'Patch draft failed');
    } finally {
      setPatchLoadingId(null);
    }
  };

  const handleDownload = async (fmt: string, ext: string) => {
    if (!id || !scan) return;
    setExportOpen(false);
    setDlError(null);
    try {
      await downloadSbom(id, fmt, `${scan.metadata.root_name}.${ext}`);
    } catch (err) {
      setDlError(err instanceof Error ? err.message : 'Download failed');
    }
  };

  if (loading) {
    return (
      <div className="flex items-center gap-2 py-20 text-xs font-mono text-[var(--ink-muted)]">
        <Loader2 className="h-4 w-4 animate-spin" /> Loading scan results...
      </div>
    );
  }

  if (authState !== 'ok') {
    return (
      <div className="space-y-4">
        <Link to="/history" className="inline-flex items-center gap-1 text-xs text-[var(--ink-muted)] hover:text-[var(--ink)]">
          <ArrowLeft className="h-3 w-3" aria-hidden="true" /> History
        </Link>
        <AuthPrompt invalid={authState === 'invalid'} context="scan results" />
      </div>
    );
  }

  if (error || !scan) {
    return (
      <div
        className="rounded-[6px] border p-5 text-xs"
        style={{
          borderColor: 'var(--danger-border)',
          backgroundColor: 'var(--danger-soft)',
          color: 'var(--danger)',
        }}
      >
        <p className="text-sm font-semibold">Unable to load scan</p>
        <p className="mt-1">{error || 'Scan data missing.'}</p>
        <Link to="/history" className="mt-3 inline-block underline">Back to history</Link>
      </div>
    );
  }

  const firstPartyCount = scan.components.filter((c) => c.origin === 'first_party').length;
  const vendoredCount = scan.components.filter((c) => c.origin === 'vendored').length;
  const unmanagedCount = scan.components.filter((c) => c.origin === 'unmanaged').length;
  const vulnsChecked = scan.vulnerabilities.checked;
  const vulnCount = scan.vulnerabilities.findings.length;
  const secCount = scan.security?.findings.length || 0;
  const secChecked = Boolean(scan.security?.checked);
  const kevCount = scan.vulnerabilities.findings.filter((f) => f.in_kev).length;

  const metrics: Array<{ label: string; value: string; tone?: string }> = [
    { label: 'Components', value: String(scan.components.length) },
    { label: 'First-party', value: String(firstPartyCount), tone: firstPartyCount > 0 ? 'var(--ok)' : undefined },
    { label: 'Vendored', value: String(vendoredCount), tone: vendoredCount > 0 ? 'var(--warn)' : undefined },
    { label: 'Unmanaged AST', value: String(unmanagedCount), tone: unmanagedCount > 0 ? 'var(--danger)' : undefined },
    {
      label: kevCount > 0 ? `Vulns (${kevCount} KEV)` : 'Vulnerabilities',
      value: vulnsChecked ? String(vulnCount) : 'Not checked',
      tone: vulnsChecked && vulnCount > 0 ? 'var(--danger)' : vulnsChecked ? 'var(--ok)' : 'var(--ink-muted)',
    },
    {
      label: 'Code & config',
      value: secChecked ? String(secCount) : 'Not run',
      tone: secChecked && secCount > 0 ? 'var(--warn)' : secChecked ? 'var(--ok)' : 'var(--ink-muted)',
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[var(--border)] pb-5">
        <div className="min-w-0">
          <Link to="/history" className="mb-1.5 inline-flex items-center gap-1 text-xs text-[var(--ink-muted)] hover:text-[var(--ink)]">
            <ArrowLeft className="h-3 w-3" aria-hidden="true" /> History
          </Link>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-2xl font-semibold tracking-tight">{scan.metadata.root_name}</h1>
            {scan.metadata.root_version && (
              <span className="rounded-[4px] border border-[var(--border)] bg-[var(--surface-subtle)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--ink-secondary)]">
                v{scan.metadata.root_version}
              </span>
            )}
            {scan.metadata.incomplete && (
              <span
                className="inline-flex items-center gap-1 rounded-[4px] border px-2 py-0.5 font-mono text-[11px]"
                style={{
                  borderColor: 'var(--warn-border)',
                  backgroundColor: 'var(--warn-soft)',
                  color: 'var(--warn)',
                }}
              >
                <AlertTriangle className="h-3 w-3" /> incomplete
              </span>
            )}
          </div>
          <p className="mt-1.5 font-mono text-[11px] text-[var(--ink-muted)]">
            {scan.metadata.ecosystems_detected.join(', ') || 'none'} · {scan.metadata.duration_ms.toFixed(1)} ms · {scan.edges.length} edges · {scan.metadata.timestamp}
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <Link
            to={`/compliance?scan=${encodeURIComponent(id || '')}`}
            className="btn-secondary inline-flex h-8 items-center rounded-[4px] px-3 text-xs font-medium"
          >
            Compliance
          </Link>
          <button
            type="button"
            onClick={() => handleDownload('cyclonedx-json', 'cdx.json')}
            className="btn-primary inline-flex h-8 items-center gap-1.5 rounded-[4px] px-3 text-xs font-medium"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            Export CDX 1.7
          </button>
          <div ref={exportRef} className="relative">
            <button
              type="button"
              onClick={() => setExportOpen((v) => !v)}
              aria-expanded={exportOpen}
              aria-haspopup="menu"
              className="btn-secondary inline-flex h-8 items-center gap-1 rounded-[4px] px-2.5 text-xs font-medium"
            >
              All formats
              <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
            {exportOpen && (
              <div
                role="menu"
                className="panel absolute right-0 z-30 mt-1.5 w-52 rounded-[6px] py-1.5 shadow-lg"
              >
                {EXPORT_GROUPS.map((grp, gi) => (
                  <div key={grp.group} className={gi > 0 ? 'mt-1 border-t border-[var(--border)] pt-1' : ''}>
                    <div className="px-3 py-1 font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">
                      {grp.group}
                    </div>
                    {grp.items.map((item) => (
                      <button
                        key={item.fmt}
                        type="button"
                        role="menuitem"
                        onClick={() => handleDownload(item.fmt, item.ext)}
                        className="flex w-full items-center justify-between px-3 py-1.5 text-left text-xs text-[var(--ink)] hover:bg-[var(--surface-subtle)]"
                      >
                        <span>{item.label}</span>
                        <Download className="h-3 w-3 text-[var(--ink-muted)]" aria-hidden="true" />
                      </button>
                    ))}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {dlError && (
        <div
          role="alert"
          className="rounded-[4px] border px-3.5 py-2 text-xs"
          style={{
            borderColor: 'var(--danger-border)',
            backgroundColor: 'var(--danger-soft)',
            color: 'var(--danger)',
          }}
        >
          {dlError}
        </div>
      )}

      <div className="panel grid grid-cols-2 divide-x divide-y divide-[var(--border)] overflow-hidden rounded-[6px] sm:grid-cols-3 lg:grid-cols-6 lg:divide-y-0">
        {metrics.map((m) => (
          <div key={m.label} className="px-4 py-3.5">
            <div className="font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">
              {m.label}
            </div>
            <div
              className="tabular mt-1 text-xl font-semibold tracking-tight"
              style={{ color: m.tone || 'var(--ink)' }}
            >
              {m.value}
            </div>
          </div>
        ))}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[var(--border)]">
        <div role="tablist" className="flex flex-wrap items-center gap-1">
          {[
            { key: 'table' as const, label: 'Inventory', count: String(filtered.length) },
            { key: 'graph' as const, label: 'Dependency graph', count: String(scan.edges.length) },
            { key: 'vulns' as const, label: 'Vulnerabilities', count: vulnsChecked ? String(vulnCount) : '—' },
            { key: 'security' as const, label: 'Code & config', count: secChecked ? String(secCount) : '—' },
            {
              key: 'intel' as const,
              label: 'Deployments & leaks',
              count: scan.repo_intel?.checked
                ? String((scan.repo_intel.deployments?.length || 0) + (scan.repo_intel.exposed_artifacts?.length || 0))
                : '—',
            },
            { key: 'triage' as const, label: 'AI triage', count: triageReport ? String(triageReport.items.length) : 'run' },
          ].map((t) => (
            <button
              key={t.key}
              type="button"
              role="tab"
              aria-selected={tab === t.key}
              onClick={() => setTab(t.key)}
              className={`relative inline-flex h-10 items-center gap-1.5 px-3 text-[13px] font-medium transition-colors whitespace-nowrap ${
                tab === t.key
                  ? 'text-[var(--ink)] after:absolute after:bottom-0 after:left-0 after:right-0 after:h-[2px] after:bg-[var(--ink)]'
                  : 'text-[var(--ink-muted)] hover:text-[var(--ink)]'
              }`}
            >
              {t.label}
              <span className="tabular font-mono text-[11px] text-[var(--ink-muted)]">{t.count}</span>
            </button>
          ))}
        </div>

        {tab === 'vulns' && vulnsChecked && (
          <div className="pb-2">
            <select
              aria-label="Filter vulnerabilities by severity"
              value={vulnSeverityFilter}
              onChange={(e) => setVulnSeverityFilter(e.target.value)}
              className="input-field h-7 rounded-[4px] px-2 text-xs"
            >
              <option value="all">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="unknown">Unknown</option>
            </select>
          </div>
        )}

        {tab === 'security' && secChecked && (
          <div className="pb-2">
            <select
              aria-label="Filter code findings by category"
              value={secCategoryFilter}
              onChange={(e) => setSecCategoryFilter(e.target.value)}
              className="input-field h-7 rounded-[4px] px-2 text-xs"
            >
              <option value="all">All categories</option>
              <option value="taint">Taint &amp; call chains</option>
              <option value="api">API auth &amp; logic</option>
              <option value="ai_deep">Deep AI (line-audited)</option>
              <option value="sast">SAST</option>
              <option value="secret">Secrets (redacted)</option>
              <option value="deployment">Deployments (Vercel/Netlify/etc.)</option>
              <option value="leak">Data leaks &amp; artifacts</option>
              <option value="bug">Config &amp; error bugs</option>
              <option value="iac">IaC / K8s / CI</option>
            </select>
          </div>
        )}
      </div>

      {tab === 'table' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative min-w-[220px] flex-1 sm:max-w-xs">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-[var(--ink-muted)]" />
              <input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter name, PURL, licence, file"
                className="input-field h-8 w-full rounded-[4px] pl-8 pr-3 text-xs"
              />
            </div>
            <select aria-label="Filter by origin" value={originFilter} onChange={(e) => setOriginFilter(e.target.value)} className="input-field h-8 rounded-[4px] px-2.5 text-xs">
              <option value="all">All origins</option>
              <option value="first_party">First-party</option>
              <option value="third_party">Third-party</option>
              <option value="vendored">Vendored</option>
              <option value="unmanaged">Unmanaged AST</option>
            </select>
            <select aria-label="Filter by directness" value={directFilter} onChange={(e) => setDirectFilter(e.target.value)} className="input-field h-8 rounded-[4px] px-2.5 text-xs">
              <option value="all">All depths</option>
              <option value="direct">Direct only</option>
              <option value="transitive">Transitive only</option>
            </select>
            <select aria-label="Filter by ecosystem" value={ecoFilter} onChange={(e) => setEcoFilter(e.target.value)} className="input-field h-8 rounded-[4px] px-2.5 text-xs">
              <option value="all">All ecosystems</option>
              {Array.from(new Set(scan.components.map((c) => c.ecosystem))).sort().map((eco) => (
                <option key={eco} value={eco}>{eco}</option>
              ))}
            </select>
            <select aria-label="Filter by vulnerability status" value={vulnFilter} onChange={(e) => setVulnFilter(e.target.value)} className="input-field h-8 rounded-[4px] px-2.5 text-xs">
              <option value="all">All vuln states</option>
              <option value="vulnerable">Vulnerable</option>
              <option value="no_known_vulnerabilities">No known</option>
              <option value="not_checked">Not checked</option>
            </select>
          </div>

          <div className="panel overflow-x-auto rounded-[6px]">
            <table className="min-w-full divide-y divide-[var(--border)] text-left text-xs">
              <thead className="bg-[var(--surface-subtle)] font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Component</th>
                  <th className="px-3 py-2.5 font-medium">Version</th>
                  <th className="px-3 py-2.5 font-medium">Ecosystem</th>
                  <th className="px-3 py-2.5 font-medium">Origin</th>
                  <th className="px-3 py-2.5 font-medium">Depth / scope</th>
                  <th className="px-3 py-2.5 font-medium">Licence</th>
                  <th className="px-3 py-2.5 font-medium">Advisories</th>
                  <th className="px-3 py-2.5 font-medium">Evidence</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border)]">
                {filtered.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="px-4 py-10 text-center text-[var(--ink-muted)]">
                      No components match the current filters.
                    </td>
                  </tr>
                ) : (
                  filtered.map((c) => {
                    const full = c.namespace ? `${c.namespace}/${c.name}` : c.name;
                    const fList = findingsByKey.get(c.key) || [];
                    const vs = scan.vulnerabilities.component_status[c.key] || 'not_checked';
                    const om = ORIGIN_META[c.origin] || ORIGIN_META.third_party;
                    const topSev = fList[0]?.severity;
                    return (
                      <tr
                        key={c.key}
                        onClick={() => setSelected(c)}
                        onKeyDown={(ev) => {
                          if (ev.key === 'Enter') setSelected(c);
                        }}
                        tabIndex={0}
                        className="cursor-pointer transition-colors hover:bg-[var(--surface-subtle)]/70"
                      >
                        <td className="px-4 py-2 font-medium text-[var(--ink)]">{full}</td>
                        <td className="tabular px-3 py-2 font-mono text-[11px] text-[var(--ink-secondary)]">
                          {c.version || c.version_constraint || 'NOASSERTION'}
                        </td>
                        <td className="px-3 py-2 font-mono text-[11px] text-[var(--ink-muted)]">{c.ecosystem}</td>
                        <td className="px-3 py-2">
                          <span
                            className="inline-block rounded-[3px] border px-1.5 py-0.5 font-mono text-[10px]"
                            style={{ color: om.color, backgroundColor: om.bg, borderColor: om.border }}
                          >
                            {om.label}
                          </span>
                        </td>
                        <td className="px-3 py-2 font-mono text-[11px] text-[var(--ink-muted)]">
                          {c.is_direct === true ? 'direct' : c.is_direct === false ? 'transitive' : 'unknown'} / {c.scope}
                        </td>
                        <td className="px-3 py-2 text-[var(--ink-secondary)]">
                          {c.licenses.length > 0 ? c.licenses.join(', ') : <span className="font-mono text-[10px] text-[var(--ink-muted)]">NOASSERTION</span>}
                        </td>
                        <td className="px-3 py-2 whitespace-nowrap">
                          {fList.length > 0 && topSev ? (
                            <span
                              className="inline-flex items-center gap-1 rounded-[3px] border px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase"
                              style={{
                                backgroundColor: SEV_STYLE[topSev].bg,
                                color: SEV_STYLE[topSev].color,
                                borderColor: SEV_STYLE[topSev].border,
                              }}
                            >
                              {fList.length} · {topSev}
                            </span>
                          ) : vs === 'no_known_vulnerabilities' ? (
                            <span className="font-mono text-[11px]" style={{ color: 'var(--ok)' }}>none known</span>
                          ) : (
                            <span className="font-mono text-[11px] text-[var(--ink-muted)]">not checked</span>
                          )}
                        </td>
                        <td className="max-w-[190px] truncate px-3 py-2 font-mono text-[11px] text-[var(--ink-muted)]" title={c.evidence[0] ? `${c.evidence[0].method}:${c.evidence[0].file}` : ''}>
                          {c.evidence[0] ? `${c.evidence[0].method}:${c.evidence[0].file}` : '—'}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'graph' && (
        <DependencyGraph
          root={scan.root_component}
          components={scan.components}
          edges={scan.edges}
          onSelect={setSelected}
          selectedKey={selected?.key}
        />
      )}

      {tab === 'vulns' && (
        <div className="space-y-4">
          {!vulnsChecked ? (
            <div className="panel rounded-[6px] p-6">
              <p className="text-sm font-medium">Vulnerabilities were not checked for this scan.</p>
              <p className="mt-1 text-xs text-[var(--ink-secondary)]">
                Re-scan with &ldquo;OSV check&rdquo; enabled to query eligible public third-party PURLs. First-party packages are always skipped and never leave the host.
              </p>
            </div>
          ) : (
            <>
              <div className="panel flex flex-wrap items-center justify-between gap-2 rounded-[6px] px-4 py-2.5 text-xs">
                <div className="inline-flex items-center gap-2 text-[var(--ink-secondary)]">
                  {vulnCount === 0 ? (
                    <ShieldCheck className="h-4 w-4" style={{ color: 'var(--ok)' }} />
                  ) : (
                    <ShieldAlert className="h-4 w-4" style={{ color: 'var(--danger)' }} />
                  )}
                  <span>
                    {scan.vulnerabilities.offline ? 'Offline cache' : 'Live OSV.dev'} ·{' '}
                    <strong className="tabular font-mono text-[var(--ink)]">{scan.vulnerabilities.skipped_first_party}</strong> first-party isolated ·{' '}
                    <strong className="tabular font-mono text-[var(--ink)]">{scan.vulnerabilities.skipped_no_purl}</strong> unversioned/unsupported skipped
                  </span>
                </div>
                {scan.vulnerabilities.checked_at && (
                  <span className="font-mono text-[11px] text-[var(--ink-muted)]">
                    checked {scan.vulnerabilities.checked_at}
                  </span>
                )}
              </div>

              {scan.vulnerabilities.lookup_errors.length > 0 && (
                <div
                  className="rounded-[4px] border px-4 py-2.5 text-xs"
                  style={{
                    borderColor: 'var(--warn-border)',
                    backgroundColor: 'var(--warn-soft)',
                    color: 'var(--warn)',
                  }}
                >
                  Lookup warning: {scan.vulnerabilities.lookup_errors.join(' | ')}
                </div>
              )}

              {patchErr && (
                <div
                  role="alert"
                  className="rounded-[4px] border px-3.5 py-2 text-xs"
                  style={{ borderColor: 'var(--danger-border)', backgroundColor: 'var(--danger-soft)', color: 'var(--danger)' }}
                >
                  {patchErr}
                </div>
              )}

              <div className="panel overflow-x-auto rounded-[6px]">
                <table className="min-w-full divide-y divide-[var(--border)] text-left text-xs">
                  <thead className="bg-[var(--surface-subtle)] font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">
                    <tr>
                      <th className="px-4 py-2.5 font-medium">Advisory</th>
                      <th className="px-3 py-2.5 font-medium">Severity</th>
                      <th className="px-3 py-2.5 font-medium">Package</th>
                      <th className="px-3 py-2.5 font-medium">Summary</th>
                      <th className="px-3 py-2.5 font-medium">Fixed in</th>
                      <th className="px-3 py-2.5 font-medium">Ref</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border)]">
                    {sortedFindings.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="px-4 py-10 text-center text-[var(--ink-muted)]">
                          {vulnCount === 0
                            ? 'No known vulnerabilities matched checked public third-party PURLs.'
                            : 'No findings match the selected severity filter.'}
                        </td>
                      </tr>
                    ) : (
                      sortedFindings.map((f, idx) => (
                        <tr key={`${f.id}-${f.component_key}-${idx}`} className="hover:bg-[var(--surface-subtle)]/60">
                          <td className="whitespace-nowrap px-4 py-2.5 font-mono font-medium">{f.id}</td>
                          <td className="whitespace-nowrap px-3 py-2.5">
                            <div className="flex flex-wrap items-center gap-1">
                              <span
                                className="tabular inline-block rounded-[3px] border px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase"
                                style={{
                                  backgroundColor: SEV_STYLE[f.severity].bg,
                                  color: SEV_STYLE[f.severity].color,
                                  borderColor: SEV_STYLE[f.severity].border,
                                }}
                              >
                                {f.severity}{f.cvss_score != null ? ` ${f.cvss_score}` : ''}
                              </span>
                              {f.in_kev && (
                                <span
                                  className="inline-block rounded-[3px] px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase"
                                  style={{ backgroundColor: '#7f1d1d', color: '#ffffff' }}
                                  title={f.kev_date_added ? `Added to CISA KEV ${f.kev_date_added}` : 'Listed in CISA KEV'}
                                >
                                  KEV
                                </span>
                              )}
                              {f.epss_score != null && (
                                <span className="tabular font-mono text-[10px] text-[var(--ink-muted)]">
                                  EPSS {(f.epss_score * 100).toFixed(1)}%
                                </span>
                              )}
                            </div>
                          </td>
                          <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] text-[var(--ink-secondary)]">
                            {f.component_name}@{f.component_version || '?'}
                          </td>
                          <td className="max-w-md px-3 py-2.5 text-[var(--ink-secondary)]">
                            {f.summary || '—'}
                          </td>
                          <td className="px-3 py-2.5 font-mono text-[11px]" style={{ color: f.fixed_versions.length > 0 ? 'var(--ok)' : 'var(--ink-muted)' }}>
                            {f.fixed_versions.length > 0 ? f.fixed_versions.join(', ') : 'none listed'}
                          </td>
                          <td className="whitespace-nowrap px-3 py-2.5">
                            {f.advisory_url ? (
                              <a
                                href={f.advisory_url}
                                target="_blank"
                                rel="noreferrer"
                                className="inline-flex items-center gap-1 font-mono text-[11px] text-[var(--accent)] hover:underline"
                              >
                                link <ExternalLink className="h-3 w-3" />
                              </a>
                            ) : '—'}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      )}

      {tab === 'security' && (
        <div className="space-y-4">
          {!secChecked ? (
            <div className="panel rounded-[6px] p-6">
              <p className="text-sm font-medium">Static code &amp; config analysis was not run for this scan.</p>
              <p className="mt-1 text-xs text-[var(--ink-secondary)]">
                Re-scan the project to run Python AST SAST, JS/TS security patterns, redacted secret scanning, and Dockerfile/Compose checks.
              </p>
            </div>
          ) : (
            <>
              <div className="panel flex flex-wrap items-center justify-between gap-2 rounded-[6px] px-4 py-2.5 text-xs text-[var(--ink-secondary)]">
                <span>
                  <strong className="tabular font-mono text-[var(--ink)]">{scan.security?.files_scanned || 0}</strong> file(s) ·{' '}
                  <strong className="tabular font-mono text-[var(--ink)]">{secCount}</strong> finding(s) ·{' '}
                  <strong className="tabular font-mono text-[var(--ink)]">{(scan.security?.findings || []).filter((f) => f.category === 'taint').length}</strong> taint ·{' '}
                  <strong className="tabular font-mono text-[var(--ink)]">{(scan.security?.findings || []).filter((f) => f.category === 'api').length}</strong> API/auth ·{' '}
                  <strong className="tabular font-mono text-[var(--ink)]">{(scan.security?.findings || []).filter((f) => f.category === 'ai_deep').length}</strong> deep AI
                </span>
                <span className="font-mono text-[11px] text-[var(--ink-muted)]">AST call-chain taint · API auth audit · Tree-sitter · Local LLM</span>
              </div>

              {patchErr && (
                <div
                  role="alert"
                  className="rounded-[4px] border px-3.5 py-2 text-xs"
                  style={{ borderColor: 'var(--danger-border)', backgroundColor: 'var(--danger-soft)', color: 'var(--danger)' }}
                >
                  {patchErr}
                </div>
              )}

              <div className="panel overflow-x-auto rounded-[6px]">
                <table className="min-w-full divide-y divide-[var(--border)] text-left text-xs">
                  <thead className="bg-[var(--surface-subtle)] font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">
                    <tr>
                      <th className="px-4 py-2.5 font-medium">Rule</th>
                      <th className="px-3 py-2.5 font-medium">Severity</th>
                      <th className="px-3 py-2.5 font-medium">Category</th>
                      <th className="px-3 py-2.5 font-medium">Location</th>
                      <th className="px-3 py-2.5 font-medium">Finding &amp; remediation</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border)]">
                    {securityFindings.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="px-4 py-10 text-center text-[var(--ink-muted)]">
                          No static security, secret, or container misconfig findings matched.
                        </td>
                      </tr>
                    ) : (
                      securityFindings.map((sf) => (
                        <tr key={sf.id} className="align-top hover:bg-[var(--surface-subtle)]/60">
                          <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px]">
                            <div className="font-medium text-[var(--ink)]">{sf.rule_id}</div>
                            {sf.cwe && <div className="text-[10px] text-[var(--ink-muted)]">{sf.cwe}</div>}
                          </td>
                          <td className="whitespace-nowrap px-3 py-2.5">
                            <span
                              className="inline-block rounded-[3px] border px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase"
                              style={{
                                backgroundColor: SEV_STYLE[sf.severity].bg,
                                color: SEV_STYLE[sf.severity].color,
                                borderColor: SEV_STYLE[sf.severity].border,
                              }}
                            >
                              {sf.severity}
                            </span>
                          </td>
                          <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] uppercase text-[var(--ink-muted)]">
                            <div>{sf.category}</div>
                            {sf.verification && (
                              <div
                                className="mt-0.5 text-[10px] lowercase"
                                style={{ color: sf.verification === 'verified_lines' || sf.verification === 'ast_taint' ? 'var(--ok)' : 'var(--ink-muted)' }}
                              >
                                {sf.verification.replace(/_/g, ' ')}
                              </div>
                            )}
                            {sf.context && sf.context !== 'production' && (
                              <div className="mt-0.5 text-[10px] lowercase text-[var(--warn)]">{sf.context}</div>
                            )}
                          </td>
                          <td className="px-3 py-2.5 font-mono text-[11px] text-[var(--ink-secondary)]">
                            {sf.file}{sf.line ? `:${sf.line}` : ''}
                            {sf.snippet && (
                              <div className="mt-1 max-w-xs truncate rounded bg-[var(--surface-subtle)] px-1.5 py-0.5 text-[10px] text-[var(--ink-muted)]" title={sf.snippet}>
                                {sf.snippet}
                              </div>
                            )}
                          </td>
                          <td className="max-w-md px-3 py-2.5 space-y-1">
                            <div className="font-medium text-[var(--ink)]">{sf.title}</div>
                            <div className="text-[var(--ink-secondary)]">{sf.remediation}</div>
                            {sf.data_flow && (
                              <div className="font-mono text-[10px] text-[var(--accent)]">flow: {sf.data_flow}</div>
                            )}
                            {sf.call_chain && sf.call_chain.length > 0 && (
                              <ol className="rounded bg-[var(--surface-subtle)] px-2 py-1 font-mono text-[10px] text-[var(--ink-muted)] space-y-0.5">
                                {sf.call_chain.map((step, si) => (
                                  <li key={si}>{si + 1}. {step}</li>
                                ))}
                              </ol>
                            )}
                            {sf.patch_suggestion && (
                              <pre className="overflow-x-auto rounded border border-[var(--border)] bg-[var(--surface-subtle)] px-2 py-1 font-mono text-[10px] text-[var(--ink)]">
                                {sf.patch_suggestion}
                              </pre>
                            )}
                            <div className="pt-1">
                              <button
                                type="button"
                                onClick={() => void handleDraftPatch(sf.id)}
                                disabled={patchLoadingId === sf.id}
                                className="btn-secondary inline-flex h-6 items-center gap-1 rounded-[4px] px-2 font-mono text-[10px] disabled:opacity-60"
                              >
                                {patchLoadingId === sf.id && <Loader2 className="h-3 w-3 animate-spin" />}
                                {patchDrafts[sf.id] ? 'Regenerate AI fix' : 'Draft AI fix'}
                              </button>
                            </div>
                            {patchDrafts[sf.id] && (
                              <div className="mt-2 space-y-1.5 rounded-[4px] border border-[var(--border-strong)] bg-[var(--surface-subtle)] p-2.5 text-[11px]">
                                <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[10px] text-[var(--ink-muted)]">
                                  <span>{patchDrafts[sf.id].provider}/{patchDrafts[sf.id].model}</span>
                                  <CopyButton text={patchDrafts[sf.id].patch_code} label="Copy snippet" />
                                </div>
                                <div className="text-[var(--ink)]">{patchDrafts[sf.id].root_cause}</div>
                                <pre className="whitespace-pre-wrap break-words rounded border border-[var(--border)] bg-[var(--code-bg)] p-2 font-mono text-[10px] text-[var(--code-ink)]">
                                  {patchDrafts[sf.id].patch_code}
                                </pre>
                                <ul className="list-disc space-y-0.5 pl-4 text-[10px] text-[var(--ink-secondary)]">
                                  {patchDrafts[sf.id].verification_steps.map((vs, vi) => (
                                    <li key={vi}>{vs}</li>
                                  ))}
                                </ul>
                                {patchDrafts[sf.id].note && (
                                  <div className="text-[10px] text-[var(--ink-muted)]">{patchDrafts[sf.id].note}</div>
                                )}
                              </div>
                            )}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      )}

      {tab === 'intel' && (
        <div className="space-y-5 text-xs">
          {!scan.repo_intel?.checked ? (
            <div className="panel rounded-[6px] p-6">
              <p className="text-sm font-medium">Deployment &amp; leak intelligence was not captured for this scan.</p>
              <p className="mt-1 text-[var(--ink-secondary)]">
                Re-scan the repository to detect Vercel, Netlify, Firebase, Cloudflare, Fly.io, Render, and Next.js configs, discovered live URLs, committed sensitive artifacts, and syntax/config errors.
              </p>
            </div>
          ) : (
            <>
              <div className="panel grid grid-cols-2 divide-x divide-y divide-[var(--border)] overflow-hidden rounded-[6px] sm:grid-cols-5 sm:divide-y-0">
                {[
                  { label: 'Platforms', value: String(scan.repo_intel.deployments.length) },
                  { label: 'Live URLs', value: String(scan.repo_intel.live_urls.length) },
                  {
                    label: 'Exposed files',
                    value: String(scan.repo_intel.exposed_artifacts.length),
                    tone: scan.repo_intel.exposed_artifacts.length > 0 ? 'var(--danger)' : 'var(--ok)',
                  },
                  {
                    label: 'Leak signals',
                    value: String(scan.repo_intel.leak_signals_count),
                    tone: scan.repo_intel.leak_signals_count > 0 ? 'var(--warn)' : 'var(--ok)',
                  },
                  {
                    label: 'Config / bug hits',
                    value: String(scan.repo_intel.bug_error_hits),
                    tone: scan.repo_intel.bug_error_hits > 0 ? 'var(--warn)' : 'var(--ok)',
                  },
                ].map((c) => (
                  <div key={c.label} className="px-4 py-3">
                    <div className="font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">{c.label}</div>
                    <div className="tabular mt-1 text-xl font-semibold" style={{ color: c.tone || 'var(--ink)' }}>{c.value}</div>
                  </div>
                ))}
              </div>

              <div className="space-y-2">
                <h2 className="font-mono text-[11px] uppercase tracking-wider text-[var(--ink-muted)]">
                  Detected deployment platforms ({scan.repo_intel.deployments.length})
                </h2>
                {scan.repo_intel.deployments.length === 0 ? (
                  <div className="panel rounded-[6px] p-5 text-[var(--ink-muted)]">
                    No Vercel, Netlify, Firebase, Cloudflare, Fly.io, Render, Next.js, or Docker deployment configs detected.
                  </div>
                ) : (
                  <div className="grid gap-3 md:grid-cols-2">
                    {scan.repo_intel.deployments.map((d, idx) => (
                      <div key={`${d.platform}-${d.config_file}-${idx}`} className="panel space-y-2 rounded-[6px] p-4">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-mono text-xs font-semibold uppercase text-[var(--ink)]">{d.platform}</span>
                          <span className="font-mono text-[11px] text-[var(--ink-muted)]">{d.config_file}</span>
                        </div>
                        {(d.name || d.project_id) && (
                          <div className="font-mono text-[11px] text-[var(--ink-secondary)]">
                            {d.name ? `name: ${d.name}` : ''}{d.name && d.project_id ? ' · ' : ''}{d.project_id ? `projectId: ${d.project_id}` : ''}
                          </div>
                        )}
                        {d.details.length > 0 && (
                          <div className="text-[11px] text-[var(--ink-secondary)]">{d.details.join(' · ')}</div>
                        )}
                        {d.issues.length > 0 ? (
                          <ul className="space-y-0.5 text-[11px]" style={{ color: 'var(--warn)' }}>
                            {d.issues.map((iss, ii) => <li key={ii}>• {iss}</li>)}
                          </ul>
                        ) : (
                          <div className="font-mono text-[10px]" style={{ color: 'var(--ok)' }}>No config issues flagged</div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {scan.repo_intel.live_urls.length > 0 && (
                <div className="panel space-y-2 rounded-[6px] p-4">
                  <div className="font-mono text-[11px] uppercase tracking-wider text-[var(--ink-muted)]">
                    Live deployment URLs referenced in repo ({scan.repo_intel.live_urls.length})
                  </div>
                  <ul className="divide-y divide-[var(--border)]">
                    {scan.repo_intel.live_urls.map((u) => (
                      <li key={u} className="flex flex-wrap items-center justify-between gap-2 py-2">
                        <a href={u} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 truncate font-mono text-[11px] text-[var(--accent)] hover:underline">
                          {u} <ExternalLink className="h-3 w-3 shrink-0" />
                        </a>
                        <Link
                          to={`/scan?tab=web&url=${encodeURIComponent(u)}`}
                          className="btn-secondary rounded-[4px] px-2.5 py-1 font-mono text-[10px] font-medium shrink-0"
                        >
                          Passive audit →
                        </Link>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              <div className="panel overflow-x-auto rounded-[6px]">
                <div className="border-b border-[var(--border)] bg-[var(--surface-subtle)] px-4 py-2 font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">
                  Exposed sensitive artifacts ({scan.repo_intel.exposed_artifacts.length})
                </div>
                <table className="min-w-full divide-y divide-[var(--border)] text-left text-xs">
                  <tbody className="divide-y divide-[var(--border)]">
                    {scan.repo_intel.exposed_artifacts.length === 0 ? (
                      <tr>
                        <td className="px-4 py-6 text-center text-[var(--ink-muted)]">
                          No committed .env, private key, DB dump, .tfstate, or credential files detected.
                        </td>
                      </tr>
                    ) : (
                      scan.repo_intel.exposed_artifacts.map((a) => (
                        <tr key={a.file}>
                          <td className="px-4 py-2.5 font-mono text-[11px] font-medium text-[var(--ink)]">{a.file}</td>
                          <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[10px] uppercase text-[var(--ink-muted)]">{a.kind}</td>
                          <td className="whitespace-nowrap px-3 py-2.5">
                            <span
                              className="inline-block rounded-[3px] border px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase"
                              style={{
                                backgroundColor: SEV_STYLE[a.severity].bg,
                                color: SEV_STYLE[a.severity].color,
                                borderColor: SEV_STYLE[a.severity].border,
                              }}
                            >
                              {a.severity}
                            </span>
                          </td>
                          <td className="tabular whitespace-nowrap px-3 py-2.5 font-mono text-[10px] text-[var(--ink-muted)]">{a.size_bytes} B</td>
                          <td className="px-3 py-2.5 text-[var(--ink-secondary)]">{a.detail}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>

              {scan.repo_intel.config_errors.length > 0 && (
                <div
                  className="rounded-[6px] border p-4 space-y-1 text-xs"
                  style={{ borderColor: 'var(--danger-border)', backgroundColor: 'var(--danger-soft)', color: 'var(--danger)' }}
                >
                  <div className="font-mono text-[11px] uppercase tracking-wider font-medium">Configuration syntax errors</div>
                  {scan.repo_intel.config_errors.map((ce, i) => (
                    <div key={i} className="font-mono text-[11px]">{ce}</div>
                  ))}
                </div>
              )}
            </>
          )}
        </div>
      )}

      {tab === 'triage' && (
        <div className="space-y-4">
          <ScanInsights scan={scan} />
          <div className="panel flex flex-wrap items-center justify-between gap-3 rounded-[6px] px-4 py-3 text-xs">
            <div className="space-y-0.5">
              <div className="font-medium text-[var(--ink)]">Open-source cybersecurity AI triage</div>
              <div className="text-[var(--ink-muted)]">
                Uses server-configured Ollama (e.g. <code className="font-mono">qwen2.5-coder:7b</code>) or OpenAI-compatible open-weight model; falls back honestly to deterministic rules when no LLM is configured.
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2 shrink-0">
              {aiModels.length > 0 && (
                <select
                  aria-label="Select AI triage model"
                  value={selectedAiModel}
                  onChange={(e) => setSelectedAiModel(e.target.value)}
                  className="input-field h-8 rounded-[4px] px-2 font-mono text-[11px]"
                >
                  {aiModels.map((m) => (
                    <option key={m} value={m}>{m}</option>
                  ))}
                </select>
              )}
              <button
                type="button"
                onClick={handleRunTriage}
                disabled={triageLoading}
                className="btn-primary inline-flex h-8 shrink-0 items-center gap-1.5 rounded-[4px] px-3.5 text-xs font-medium disabled:opacity-60"
              >
                {triageLoading && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                {triageReport ? 'Re-run triage' : 'Run triage'}
              </button>
            </div>
          </div>

          {triageErr && (
            <div
              role="alert"
              className="rounded-[4px] border px-3.5 py-2 text-xs"
              style={{ borderColor: 'var(--danger-border)', backgroundColor: 'var(--danger-soft)', color: 'var(--danger)' }}
            >
              {triageErr}
            </div>
          )}

          {triageReport && (
            <div className="space-y-4">
              <div className="panel rounded-[6px] p-4">
                <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-[var(--ink-muted)]">
                  <span>
                    engine: <strong className="text-[var(--ink)]">{triageReport.provider}</strong> / {triageReport.model}
                  </span>
                  <span>{triageReport.generated_at}</span>
                </div>
                <p className="mt-2 text-xs leading-relaxed text-[var(--ink)]">{triageReport.overview}</p>
                {triageReport.note && (
                  <p className="mt-2 border-t border-[var(--border)] pt-2 text-[11px] text-[var(--ink-muted)]">
                    {triageReport.note}
                  </p>
                )}
              </div>

              {triageReport.items.length > 0 && (
                <div className="panel overflow-hidden rounded-[6px]">
                  <ul className="divide-y divide-[var(--border)]">
                    {triageReport.items.map((it, idx) => (
                      <li key={`${it.finding_id}-${idx}`} className="grid gap-3 px-4 py-3 text-xs sm:grid-cols-12">
                        <div className="flex items-start gap-2.5 sm:col-span-4">
                          <span className="tabular mt-0.5 font-mono text-[11px] text-[var(--ink-muted)]">
                            #{it.priority}
                          </span>
                          <div>
                            <div className="font-medium text-[var(--ink)]">{it.title}</div>
                            <span
                              className="mt-1 inline-block rounded-[3px] border px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase"
                              style={{
                                backgroundColor: SEV_STYLE[it.severity].bg,
                                color: SEV_STYLE[it.severity].color,
                                borderColor: SEV_STYLE[it.severity].border,
                              }}
                            >
                              {it.severity}
                            </span>
                          </div>
                        </div>
                        <div className="space-y-1 sm:col-span-8">
                          <p className="text-[var(--ink-secondary)]">{it.summary}</p>
                          <p className="font-medium text-[var(--ink)]">Fix: <span className="font-normal text-[var(--ink-secondary)]">{it.remediation}</span></p>
                        </div>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}

          <div className="panel space-y-3 rounded-[6px] p-4 text-xs">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="space-y-0.5">
                <div className="font-medium text-[var(--ink)]">Multi-model consensus council</div>
                <p className="text-[var(--ink-muted)]">
                  Runs 2–3 local open-weight models sequentially against redacted findings to reduce single-model false positives.
                </p>
              </div>
              <button
                type="button"
                onClick={() => void handleRunCouncil()}
                disabled={councilLoading || councilModels.length === 0}
                className="btn-primary inline-flex h-8 shrink-0 items-center gap-1.5 rounded-[4px] px-3.5 text-xs font-medium disabled:opacity-60"
              >
                {councilLoading && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                Run consensus council
              </button>
            </div>
            {aiModels.length > 0 ? (
              <div className="flex flex-wrap gap-2">
                {aiModels.map((mdl) => {
                  const checked = councilModels.includes(mdl);
                  const disabled = !checked && councilModels.length >= 3;
                  return (
                    <label
                      key={mdl}
                      className={`inline-flex cursor-pointer items-center gap-1.5 rounded-[4px] border px-2.5 py-1 font-mono text-[11px] ${
                        checked
                          ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--ink)]'
                          : 'border-[var(--border)] bg-[var(--surface-subtle)] text-[var(--ink-secondary)]'
                      } ${disabled ? 'opacity-50' : ''}`}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        disabled={disabled}
                        onChange={() => toggleCouncilModel(mdl)}
                        className="accent-[var(--accent)]"
                      />
                      {mdl}
                    </label>
                  );
                })}
              </div>
            ) : (
              <p className="font-mono text-[11px] text-[var(--ink-muted)]">
                No local LLM models detected. Configure Ollama to run multi-model verification.
              </p>
            )}
            {councilErr && (
              <div
                role="alert"
                className="rounded-[4px] border px-3 py-2 text-xs"
                style={{ borderColor: 'var(--danger-border)', backgroundColor: 'var(--danger-soft)', color: 'var(--danger)' }}
              >
                {councilErr}
              </div>
            )}
            {councilReport && (
              <div className="space-y-2 border-t border-[var(--border)] pt-3">
                <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-[var(--ink-muted)]">
                  <span>
                    succeeded: <strong className="text-[var(--ink)]">{councilReport.models_succeeded.join(', ') || 'none'}</strong>
                  </span>
                  <span>{councilReport.generated_at}</span>
                </div>
                {councilReport.errors.length > 0 && (
                  <p className="font-mono text-[11px]" style={{ color: 'var(--warn)' }}>
                    errors: {councilReport.errors.join(' | ')}
                  </p>
                )}
                {councilReport.items.length > 0 ? (
                  <div className="overflow-x-auto rounded-[4px] border border-[var(--border)]">
                    <table className="min-w-full divide-y divide-[var(--border)] text-left text-xs">
                      <thead className="bg-[var(--surface-subtle)] font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">
                        <tr>
                          <th className="px-3 py-2 font-medium">Finding</th>
                          <th className="px-3 py-2 font-medium">Consensus</th>
                          <th className="px-3 py-2 font-medium">Agreement</th>
                          <th className="px-3 py-2 font-medium">Votes</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[var(--border)]">
                        {councilReport.items.map((ci) => {
                          const vColor =
                            ci.consensus_verdict === 'unanimous_risk'
                              ? 'var(--danger)'
                              : ci.consensus_verdict === 'majority_risk'
                                ? 'var(--warn)'
                                : ci.consensus_verdict === 'likely_benign'
                                  ? 'var(--ok)'
                                  : 'var(--accent)';
                          return (
                            <tr key={ci.finding_id} className="align-top">
                              <td className="px-3 py-2">
                                <div className="font-medium text-[var(--ink)]">{ci.title}</div>
                                <div className="mt-0.5 font-mono text-[10px] text-[var(--ink-muted)]">
                                  {ci.severity}{ci.in_kev ? ' · KEV' : ''}{ci.epss_pct ? ` · EPSS ${ci.epss_pct}` : ''} · {ci.file_context}
                                </div>
                              </td>
                              <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px]" style={{ color: vColor }}>
                                {ci.consensus_verdict.replace(/_/g, ' ')}
                              </td>
                              <td className="tabular whitespace-nowrap px-3 py-2 font-mono text-[11px]">
                                {ci.agreement_pct.toFixed(0)}%
                              </td>
                              <td className="px-3 py-2 space-y-1 text-[11px]">
                                {ci.votes.map((vt) => (
                                  <div key={vt.model}>
                                    <span className="font-mono text-[var(--ink)]">{vt.model}</span>{' '}
                                    <span className="font-mono text-[10px] uppercase text-[var(--ink-muted)]">[{vt.verdict}]</span>{' '}
                                    <span className="text-[var(--ink-secondary)]">{vt.rationale}</span>
                                  </div>
                                ))}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p className="text-[var(--ink-muted)]">{councilReport.note || 'No consensus items returned.'}</p>
                )}
              </div>
            )}
          </div>

          <div className="panel space-y-3 rounded-[6px] p-4 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="space-y-0.5">
                <div className="font-medium text-[var(--ink)]">Grounded security copilot</div>
                <p className="text-[var(--ink-muted)]">Ask questions strictly over this scan&rsquo;s redacted dossier (CVEs, rule IDs, file:line, NTIA gaps).</p>
              </div>
              {chatMeta && <span className="font-mono text-[10px] text-[var(--ink-muted)]">{chatMeta}</span>}
            </div>
            <div className="flex flex-wrap gap-1.5">
              {[
                'What should I fix first?',
                'Which findings look like false positives?',
                'Summarize NTIA compliance gaps',
                'Give upgrade commands for vulnerable packages',
              ].map((q) => (
                <button
                  key={q}
                  type="button"
                  disabled={chatLoading}
                  onClick={() => void handleSendChat(q)}
                  className="btn-secondary rounded-[4px] px-2.5 py-1 text-[11px] disabled:opacity-60"
                >
                  {q}
                </button>
              ))}
            </div>
            {chatHistory.length > 0 && (
              <div className="max-h-72 space-y-2 overflow-y-auto rounded-[4px] border border-[var(--border)] bg-[var(--surface-subtle)] p-3">
                {chatHistory.map((msg, i) => (
                  <div
                    key={i}
                    className={`rounded-[4px] px-3 py-2 ${
                      msg.role === 'user'
                        ? 'ml-8 bg-[var(--accent-soft)] text-[var(--ink)]'
                        : 'mr-4 border border-[var(--border)] bg-[var(--surface)] text-[var(--ink-secondary)]'
                    }`}
                  >
                    <div className="mb-0.5 font-mono text-[9px] uppercase tracking-wider text-[var(--ink-muted)]">
                      {msg.role}
                    </div>
                    <div className="whitespace-pre-wrap leading-relaxed">{msg.content}</div>
                  </div>
                ))}
              </div>
            )}
            {chatErr && (
              <div
                role="alert"
                className="rounded-[4px] border px-3 py-2 text-xs"
                style={{ borderColor: 'var(--danger-border)', backgroundColor: 'var(--danger-soft)', color: 'var(--danger)' }}
              >
                {chatErr}
              </div>
            )}
            <form
              className="flex gap-2"
              onSubmit={(e) => {
                e.preventDefault();
                void handleSendChat();
              }}
            >
              <input
                type="text"
                value={chatInput}
                onChange={(e) => setChatInput(e.target.value)}
                placeholder="Ask about CVEs, taint paths, licences, or fixes..."
                className="input-field h-8 flex-1 rounded-[4px] px-3 text-xs"
              />
              <button
                type="submit"
                disabled={chatLoading || !chatInput.trim()}
                className="btn-primary inline-flex h-8 items-center gap-1.5 rounded-[4px] px-3.5 text-xs font-medium disabled:opacity-60"
              >
                {chatLoading && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                Ask
              </button>
            </form>
          </div>
        </div>
      )}

      {selected && (
        <div
          className="fixed inset-0 z-40 flex justify-end bg-black/35"
          onClick={(e) => {
            if (e.target === e.currentTarget) setSelected(null);
          }}
        >
          <aside
            aria-label="Component details"
            className="flex h-full w-full max-w-md flex-col overflow-y-auto border-l border-[var(--border)] bg-[var(--surface)] p-6 shadow-2xl"
          >
            <div className="flex items-start justify-between gap-3 border-b border-[var(--border)] pb-4">
              <div className="min-w-0">
                <h2 className="truncate text-base font-semibold">
                  {selected.namespace ? `${selected.namespace}/${selected.name}` : selected.name}
                </h2>
                <div className="mt-1 flex items-center gap-2">
                  <p className="truncate font-mono text-[11px] text-[var(--ink-muted)]">
                    {selected.purl || 'No PURL'}
                  </p>
                  {selected.purl && <CopyButton text={selected.purl} label="Copy" />}
                </div>
              </div>
              <button
                type="button"
                onClick={() => setSelected(null)}
                className="rounded-[4px] p-1 text-[var(--ink-muted)] hover:bg-[var(--surface-subtle)] hover:text-[var(--ink)]"
                aria-label="Close detail drawer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <dl className="grid grid-cols-2 gap-x-4 gap-y-3 border-b border-[var(--border)] py-4 text-xs">
              <div><dt className="font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">Version</dt><dd className="tabular mt-0.5 font-mono">{selected.version || 'NOASSERTION'}</dd></div>
              <div><dt className="font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">Confidence</dt><dd className="mt-0.5 capitalize">{selected.confidence}</dd></div>
              <div><dt className="font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">Origin</dt><dd className="mt-0.5 font-mono">{selected.origin.replace('_', '-')}</dd></div>
              <div><dt className="font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">Supplier</dt><dd className="mt-0.5">{selected.supplier || 'NOASSERTION'}</dd></div>
              <div className="col-span-2"><dt className="font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">Licences</dt><dd className="mt-0.5">{selected.licenses.join(', ') || 'NOASSERTION'}</dd></div>
            </dl>

            <div className="border-b border-[var(--border)] py-4">
              <h3 className="font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">
                Evidence ({selected.evidence.length})
              </h3>
              <ul className="mt-2.5 divide-y divide-[var(--border)] text-xs">
                {selected.evidence.map((ev, i) => (
                  <li key={i} className="py-2 first:pt-0 last:pb-0">
                    <div className="font-mono text-[11px] font-medium text-[var(--accent)]">
                      {ev.method} · {ev.file}{ev.line ? `:${ev.line}` : ''}
                    </div>
                    <div className="mt-0.5 text-[var(--ink-secondary)]">{ev.detail}</div>
                  </li>
                ))}
              </ul>
            </div>

            {selected.hashes.length > 0 && (
              <div className="border-b border-[var(--border)] py-4">
                <h3 className="font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">
                  Hashes
                </h3>
                <ul className="mt-2 space-y-1.5 font-mono text-[11px]">
                  {selected.hashes.map((h, i) => (
                    <li key={i} className="break-all rounded-[4px] border border-[var(--border)] bg-[var(--surface-subtle)] p-2">
                      <span className="text-[var(--ink-muted)]">{h.algorithm} </span>
                      <span>{h.value}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {(findingsByKey.get(selected.key) || []).length > 0 && (
              <div className="py-4">
                <h3 className="font-mono text-[10px] uppercase tracking-wider" style={{ color: 'var(--danger)' }}>
                  Vulnerabilities
                </h3>
                <ul className="mt-2.5 space-y-2 text-xs">
                  {(findingsByKey.get(selected.key) || []).map((f) => (
                    <li
                      key={f.id}
                      className="rounded-[4px] border p-3"
                      style={{ borderColor: 'var(--danger-border)', backgroundColor: 'var(--danger-soft)' }}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-medium text-[var(--ink)]">{f.id}</span>
                        <span
                          className="rounded-[3px] border px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase"
                          style={{
                            backgroundColor: SEV_STYLE[f.severity].bg,
                            color: SEV_STYLE[f.severity].color,
                            borderColor: SEV_STYLE[f.severity].border,
                          }}
                        >
                          {f.severity}
                        </span>
                      </div>
                      {f.summary && <p className="mt-1.5 text-[var(--ink-secondary)]">{f.summary}</p>}
                      {f.fixed_versions.length > 0 && (
                        <p className="mt-1 font-mono text-[11px] text-[var(--ink)]">Fixed in: {f.fixed_versions.join(', ')}</p>
                      )}
                      {f.advisory_url && (
                        <a href={f.advisory_url} target="_blank" rel="noreferrer" className="mt-1.5 inline-flex items-center gap-1 font-mono text-[11px] text-[var(--accent)] hover:underline">
                          Advisory <ExternalLink className="h-3 w-3" />
                        </a>
                      )}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </aside>
        </div>
      )}
    </div>
  );
}
