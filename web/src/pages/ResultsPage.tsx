import { useEffect, useMemo, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import {
  AlertTriangle,
  Download,
  ExternalLink,
  Loader2,
  Search,
  ShieldAlert,
  X,
} from 'lucide-react';
import {
  ApiError,
  downloadSbom,
  getScan,
  type ComponentItem,
  type ScanResult,
  type VulnerabilityFinding,
} from '../api';
import { DependencyGraph } from '../components/DependencyGraph';

const ORIGIN_BADGE: Record<string, string> = {
  first_party: 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950/70 dark:text-emerald-300',
  third_party: 'bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300',
  vendored: 'bg-amber-100 text-amber-800 dark:bg-amber-950/70 dark:text-amber-300',
  unmanaged: 'bg-rose-100 text-rose-800 dark:bg-rose-950/70 dark:text-rose-300',
};

const SEV_BADGE: Record<string, string> = {
  critical: 'bg-rose-600 text-white',
  high: 'bg-orange-600 text-white',
  medium: 'bg-amber-500 text-slate-950',
  low: 'bg-sky-600 text-white',
  unknown: 'bg-slate-500 text-white',
};

export function ResultsPage() {
  const { id } = useParams<{ id: string }>();
  const [scan, setScan] = useState<ScanResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [dlError, setDlError] = useState<string | null>(null);

  const [query, setQuery] = useState('');
  const [originFilter, setOriginFilter] = useState('all');
  const [directFilter, setDirectFilter] = useState('all');
  const [ecoFilter, setEcoFilter] = useState('all');
  const [vulnFilter, setVulnFilter] = useState('all');
  const [selected, setSelected] = useState<ComponentItem | null>(null);
  const [tab, setTab] = useState<'table' | 'graph'>('table');

  useEffect(() => {
    if (!id) return;
    let cancelled = false;
    setLoading(true);
    setError(null);
    getScan(id)
      .then((res) => {
        if (!cancelled) setScan(res);
      })
      .catch((err) => {
        if (!cancelled) {
          if (err instanceof ApiError && err.status === 401) {
            setError('Unauthorized (401). Enter SBOMFORGE_API_KEY via "API Key" in the top bar.');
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
  }, [id]);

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

  const handleDownload = async (fmt: string, ext: string) => {
    if (!id || !scan) return;
    setDlError(null);
    try {
      await downloadSbom(id, fmt, `${scan.metadata.root_name}.${ext}`);
    } catch (err) {
      setDlError(err instanceof Error ? err.message : 'Download failed');
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center gap-2 py-20 text-sm text-slate-500">
        <Loader2 className="h-5 w-5 animate-spin" /> Loading scan results...
      </div>
    );
  }

  if (error || !scan) {
    return (
      <div className="rounded-xl border border-rose-300 bg-rose-50 p-6 text-sm text-rose-800 dark:border-rose-900 dark:bg-rose-950/40 dark:text-rose-200">
        <p className="font-semibold">Unable to load scan</p>
        <p className="mt-1">{error || 'Scan data missing.'}</p>
        <Link to="/history" className="mt-4 inline-block underline">Back to History</Link>
      </div>
    );
  }

  const firstPartyCount = scan.components.filter((c) => c.origin === 'first_party').length;
  const vendoredCount = scan.components.filter((c) => c.origin === 'vendored').length;
  const unmanagedCount = scan.components.filter((c) => c.origin === 'unmanaged').length;
  const vulnsChecked = scan.vulnerabilities.checked;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-2xl font-bold tracking-tight">{scan.metadata.root_name}</h1>
            {scan.metadata.root_version && (
              <span className="rounded bg-slate-200 px-2 py-0.5 font-mono text-xs dark:bg-slate-800">
                v{scan.metadata.root_version}
              </span>
            )}
            {scan.metadata.incomplete && (
              <span className="inline-flex items-center gap-1 rounded-full bg-amber-100 px-2.5 py-0.5 text-xs font-medium text-amber-800 dark:bg-amber-950/70 dark:text-amber-300">
                <AlertTriangle className="h-3 w-3" /> Incomplete
              </span>
            )}
          </div>
          <p className="mt-1 font-mono text-xs text-slate-500 dark:text-slate-400">
            {scan.metadata.ecosystems_detected.join(', ') || 'no ecosystems'} · {scan.metadata.duration_ms.toFixed(1)} ms core scan · {scan.edges.length} edges · {scan.metadata.timestamp}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Link
            to={`/compliance?scan=${encodeURIComponent(id || '')}`}
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:hover:bg-slate-800"
          >
            Compliance &amp; NTIA
          </Link>
          <button type="button" onClick={() => handleDownload('cyclonedx-json', 'cdx.json')} className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-700">
            <Download className="h-3.5 w-3.5" /> CDX 1.7 JSON
          </button>
          <button type="button" onClick={() => handleDownload('cyclonedx-xml', 'cdx.xml')} className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:hover:bg-slate-800">
            <Download className="h-3.5 w-3.5" /> CDX XML
          </button>
          <button type="button" onClick={() => handleDownload('cyclonedx-1.6-json', '1.6.cdx.json')} className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:hover:bg-slate-800">
            <Download className="h-3.5 w-3.5" /> CDX 1.6
          </button>
          <button type="button" onClick={() => handleDownload('spdx-json', 'spdx.json')} className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:hover:bg-slate-800">
            <Download className="h-3.5 w-3.5" /> SPDX JSON
          </button>
          <button type="button" onClick={() => handleDownload('spdx-tv', 'spdx')} className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:hover:bg-slate-800">
            <Download className="h-3.5 w-3.5" /> SPDX Tag-Value
          </button>
          <button type="button" onClick={() => handleDownload('vex-json', 'vex.json')} className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:hover:bg-slate-800">
            <Download className="h-3.5 w-3.5" /> VDR/VEX
          </button>
          <button type="button" onClick={() => handleDownload('csv', 'csv')} className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:hover:bg-slate-800">
            CSV
          </button>
          <button type="button" onClick={() => handleDownload('html', 'html')} className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:hover:bg-slate-800">
            HTML
          </button>
        </div>
      </div>

      {dlError && (
        <div role="alert" className="rounded-lg border border-rose-300 bg-rose-50 px-4 py-2 text-xs text-rose-800 dark:border-rose-900 dark:bg-rose-950/40 dark:text-rose-200">
          {dlError}
        </div>
      )}

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        {[
          { label: 'Total Components', val: String(scan.components.length) },
          { label: 'First-Party', val: String(firstPartyCount) },
          { label: 'Vendored', val: String(vendoredCount) },
          { label: 'Unmanaged AST', val: String(unmanagedCount) },
          {
            label: 'Vulnerabilities',
            val: vulnsChecked ? String(scan.vulnerabilities.findings.length) : 'Not checked',
          },
          {
            label: 'NTIA Check',
            val: scan.ntia ? (scan.ntia.passed ? 'PASS' : 'PARTIAL') : 'N/A',
          },
        ].map((card) => (
          <div key={card.label} className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
            <div className="text-[11px] font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">
              {card.label}
            </div>
            <div className="mt-1 text-2xl font-bold">{card.val}</div>
          </div>
        ))}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div role="tablist" className="inline-flex rounded-lg border border-slate-200 bg-white p-1 dark:border-slate-800 dark:bg-slate-900">
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'table'}
            onClick={() => setTab('table')}
            className={`rounded-md px-3 py-1.5 text-xs font-medium ${tab === 'table' ? 'bg-sky-600 text-white' : 'text-slate-600 dark:text-slate-300'}`}
          >
            Component Inventory ({filtered.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'graph'}
            onClick={() => setTab('graph')}
            className={`rounded-md px-3 py-1.5 text-xs font-medium ${tab === 'graph' ? 'bg-sky-600 text-white' : 'text-slate-600 dark:text-slate-300'}`}
          >
            Dependency Graph
          </button>
        </div>

        {tab === 'table' && (
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400" />
              <input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search name, PURL, licence, file..."
                className="w-60 rounded-lg border border-slate-300 bg-white py-1.5 pl-8 pr-3 text-xs dark:border-slate-700 dark:bg-slate-900"
              />
            </div>
            <select aria-label="Filter by origin" value={originFilter} onChange={(e) => setOriginFilter(e.target.value)} className="rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-900">
              <option value="all">All origins</option>
              <option value="first_party">First-party</option>
              <option value="third_party">Third-party</option>
              <option value="vendored">Vendored</option>
              <option value="unmanaged">Unmanaged AST</option>
            </select>
            <select aria-label="Filter by directness" value={directFilter} onChange={(e) => setDirectFilter(e.target.value)} className="rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-900">
              <option value="all">Direct &amp; Transitive</option>
              <option value="direct">Direct only</option>
              <option value="transitive">Transitive only</option>
            </select>
            <select aria-label="Filter by ecosystem" value={ecoFilter} onChange={(e) => setEcoFilter(e.target.value)} className="rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-900">
              <option value="all">All ecosystems</option>
              {Array.from(new Set(scan.components.map((c) => c.ecosystem))).sort().map((eco) => (
                <option key={eco} value={eco}>{eco}</option>
              ))}
            </select>
            <select aria-label="Filter by vulnerability status" value={vulnFilter} onChange={(e) => setVulnFilter(e.target.value)} className="rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-900">
              <option value="all">All vuln states</option>
              <option value="vulnerable">Vulnerable</option>
              <option value="no_known_vulnerabilities">No known vulns</option>
              <option value="not_checked">Not checked</option>
            </select>
          </div>
        )}
      </div>

      {tab === 'table' ? (
        <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <table className="min-w-full divide-y divide-slate-200 text-left text-xs dark:divide-slate-800">
            <thead className="bg-slate-50 text-[11px] uppercase tracking-wide text-slate-600 dark:bg-slate-950 dark:text-slate-400">
              <tr>
                <th className="px-4 py-3 font-semibold">Component</th>
                <th className="px-3 py-3 font-semibold">Version</th>
                <th className="px-3 py-3 font-semibold">Ecosystem</th>
                <th className="px-3 py-3 font-semibold">Origin</th>
                <th className="px-3 py-3 font-semibold">Depth / Scope</th>
                <th className="px-3 py-3 font-semibold">Licence</th>
                <th className="px-3 py-3 font-semibold">Vuln Status</th>
                <th className="px-3 py-3 font-semibold">Evidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-10 text-center text-slate-500">
                    No components match the current filters.
                  </td>
                </tr>
              ) : (
                filtered.map((c) => {
                  const full = c.namespace ? `${c.namespace}/${c.name}` : c.name;
                  const fList = findingsByKey.get(c.key) || [];
                  const vs = scan.vulnerabilities.component_status[c.key] || 'not_checked';
                  return (
                    <tr
                      key={c.key}
                      onClick={() => setSelected(c)}
                      onKeyDown={(ev) => {
                        if (ev.key === 'Enter') setSelected(c);
                      }}
                      tabIndex={0}
                      className="cursor-pointer hover:bg-sky-50/60 dark:hover:bg-slate-800/60"
                    >
                      <td className="px-4 py-2.5 font-medium">{full}</td>
                      <td className="px-3 py-2.5 font-mono">{c.version || c.version_constraint || 'NOASSERTION'}</td>
                      <td className="px-3 py-2.5 font-mono text-slate-600 dark:text-slate-400">{c.ecosystem}</td>
                      <td className="px-3 py-2.5">
                        <span className={`rounded px-2 py-0.5 text-[11px] font-medium ${ORIGIN_BADGE[c.origin] || ''}`}>
                          {c.origin.replace('_', '-')}
                        </span>
                      </td>
                      <td className="px-3 py-2.5 text-slate-600 dark:text-slate-400">
                        {c.is_direct === true ? 'direct' : c.is_direct === false ? 'transitive' : 'unknown'} · {c.scope}
                      </td>
                      <td className="px-3 py-2.5">{c.licenses.length > 0 ? c.licenses.join(', ') : 'NOASSERTION'}</td>
                      <td className="px-3 py-2.5">
                        {fList.length > 0 ? (
                          <span className={`inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-semibold ${SEV_BADGE[fList[0].severity]}`}>
                            <ShieldAlert className="h-3 w-3" /> {fList.length} ({fList[0].severity})
                          </span>
                        ) : vs === 'no_known_vulnerabilities' ? (
                          <span className="text-emerald-700 dark:text-emerald-400">No known</span>
                        ) : (
                          <span className="text-slate-500">Not checked</span>
                        )}
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-slate-500">
                        {c.evidence[0] ? `${c.evidence[0].method}:${c.evidence[0].file}` : '—'}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      ) : (
        <DependencyGraph
          root={scan.root_component}
          components={scan.components}
          edges={scan.edges}
          onSelect={setSelected}
          selectedKey={selected?.key}
        />
      )}

      {selected && (
        <aside
          aria-label="Component details"
          className="fixed inset-y-0 right-0 z-40 w-full max-w-md overflow-y-auto border-l border-slate-200 bg-white p-6 shadow-2xl dark:border-slate-800 dark:bg-slate-900"
        >
          <div className="flex items-start justify-between gap-2">
            <div>
              <h2 className="text-lg font-bold">{selected.namespace ? `${selected.namespace}/${selected.name}` : selected.name}</h2>
              <p className="font-mono text-xs text-slate-500">{selected.purl || 'No PURL'}</p>
            </div>
            <button type="button" onClick={() => setSelected(null)} className="rounded p-1 hover:bg-slate-100 dark:hover:bg-slate-800" aria-label="Close detail drawer">
              <X className="h-4 w-4" />
            </button>
          </div>
          <dl className="mt-5 grid grid-cols-2 gap-3 text-xs">
            <div><dt className="text-slate-500">Version</dt><dd className="font-mono font-medium">{selected.version || 'NOASSERTION'}</dd></div>
            <div><dt className="text-slate-500">Confidence</dt><dd className="font-medium capitalize">{selected.confidence}</dd></div>
            <div><dt className="text-slate-500">Origin</dt><dd className="font-medium">{selected.origin}</dd></div>
            <div><dt className="text-slate-500">Supplier</dt><dd className="font-medium">{selected.supplier || 'NOASSERTION'}</dd></div>
            <div className="col-span-2"><dt className="text-slate-500">Licences</dt><dd className="font-medium">{selected.licenses.join(', ') || 'NOASSERTION'}</dd></div>
          </dl>

          <div className="mt-6">
            <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-500">Evidence ({selected.evidence.length})</h3>
            <ul className="mt-2 space-y-2 text-xs">
              {selected.evidence.map((ev, i) => (
                <li key={i} className="rounded-lg border border-slate-200 bg-slate-50 p-2.5 dark:border-slate-800 dark:bg-slate-950">
                  <div className="font-mono font-semibold text-sky-700 dark:text-sky-400">
                    {ev.method} · {ev.file}{ev.line ? `:${ev.line}` : ''}
                  </div>
                  <div className="mt-0.5 text-slate-600 dark:text-slate-400">{ev.detail}</div>
                </li>
              ))}
            </ul>
          </div>

          {selected.hashes.length > 0 && (
            <div className="mt-6">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-500">Cryptographic Hashes</h3>
              <ul className="mt-2 space-y-1.5 text-[11px] font-mono">
                {selected.hashes.map((h, i) => (
                  <li key={i} className="break-all rounded bg-slate-100 p-2 dark:bg-slate-950">
                    <strong>{h.algorithm}:</strong> {h.value}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {(findingsByKey.get(selected.key) || []).length > 0 && (
            <div className="mt-6">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-rose-600">Vulnerabilities</h3>
              <ul className="mt-2 space-y-2 text-xs">
                {(findingsByKey.get(selected.key) || []).map((f) => (
                  <li key={f.id} className="rounded-lg border border-rose-200 bg-rose-50 p-3 dark:border-rose-900 dark:bg-rose-950/40">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold">{f.id}</span>
                      <span className={`rounded px-1.5 py-0.5 text-[10px] font-bold uppercase ${SEV_BADGE[f.severity]}`}>{f.severity}</span>
                    </div>
                    {f.summary && <p className="mt-1 text-slate-700 dark:text-slate-300">{f.summary}</p>}
                    {f.fixed_versions.length > 0 && (
                      <p className="mt-1 font-mono text-[11px]">Fixed in: {f.fixed_versions.join(', ')}</p>
                    )}
                    {f.advisory_url && (
                      <a href={f.advisory_url} target="_blank" rel="noreferrer" className="mt-1.5 inline-flex items-center gap-1 text-sky-700 underline dark:text-sky-400">
                        Advisory <ExternalLink className="h-3 w-3" />
                      </a>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </aside>
      )}
    </div>
  );
}
