import { useMemo, useState } from 'react';
import type { ComponentItem, DependencyEdge, Origin } from '../api';

interface Props {
  root: ComponentItem;
  components: ComponentItem[];
  edges: DependencyEdge[];
  onSelect: (comp: ComponentItem | null) => void;
  selectedKey?: string | null;
}

const ORIGIN_COLOR: Record<Origin | 'root', string> = {
  root: '#0284c7',
  first_party: '#059669',
  vendored: '#d97706',
  unmanaged: '#dc2626',
  third_party: '#475569',
};

const MAX_NODES = 120;

export function DependencyGraph({ root, components, edges, onSelect, selectedKey }: Props) {
  const [zoom, setZoom] = useState(1);
  const [showAllHint, setShowAllHint] = useState(false);

  const layout = useMemo(() => {
    const allComps = new Map<string, ComponentItem>();
    allComps.set(root.key, root);
    for (const c of components) allComps.set(c.key, c);

    // BFS layers from root, capped at MAX_NODES so large repos remain smooth & readable
    const adj = new Map<string, string[]>();
    for (const e of edges) {
      if (!allComps.has(e.parent) || !allComps.has(e.child)) continue;
      const list = adj.get(e.parent) || [];
      list.push(e.child);
      adj.set(e.parent, list);
    }

    const depth = new Map<string, number>();
    const queue: string[] = [root.key];
    depth.set(root.key, 0);
    const ordered: string[] = [];
    while (queue.length > 0 && ordered.length < MAX_NODES) {
      const cur = queue.shift()!;
      ordered.push(cur);
      const d = depth.get(cur) || 0;
      for (const nxt of adj.get(cur) || []) {
        if (!depth.has(nxt) && ordered.length + queue.length < MAX_NODES) {
          depth.set(nxt, Math.min(d + 1, 5));
          queue.push(nxt);
        }
      }
    }
    const truncated = components.length + 1 > ordered.length;

    const layers = new Map<number, string[]>();
    for (const k of ordered) {
      const d = depth.get(k) || 0;
      const l = layers.get(d) || [];
      l.push(k);
      layers.set(d, l);
    }

    const colW = 280;
    const rowH = 54;
    const maxRows = Math.max(1, ...Array.from(layers.values()).map((a) => a.length));
    const width = Math.max(960, (layers.size + 0.5) * colW);
    const height = Math.max(360, Math.min(1800, maxRows * rowH + 80));

    const pos = new Map<string, { x: number; y: number }>();
    for (const [d, keys] of layers.entries()) {
      const x = 120 + d * colW;
      const totalH = Math.max(rowH, (keys.length - 1) * rowH);
      const startY = (height - totalH) / 2;
      keys.forEach((k, i) => {
        pos.set(k, { x, y: startY + i * rowH });
      });
    }

    const visibleEdges = edges.filter((e) => pos.has(e.parent) && pos.has(e.child));
    return { width, height, ordered, pos, visibleEdges, allComps, truncated };
  }, [root, components, edges]);

  return (
    <div className="rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-4 py-3 text-xs dark:border-slate-800">
        <div className="flex flex-wrap items-center gap-3 text-slate-600 dark:text-slate-300">
          {([
            ['root', 'Root'],
            ['first_party', 'First-party'],
            ['third_party', 'Third-party'],
            ['vendored', 'Vendored'],
            ['unmanaged', 'Unmanaged AST'],
          ] as const).map(([k, label]) => (
            <span key={k} className="inline-flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: ORIGIN_COLOR[k] }} />
              {label}
            </span>
          ))}
        </div>
        <div className="flex items-center gap-2">
          {layout.truncated && (
            <button
              type="button"
              onClick={() => setShowAllHint((v) => !v)}
              className="rounded border border-amber-300 bg-amber-50 px-2 py-0.5 text-amber-800 dark:border-amber-700 dark:bg-amber-950/60 dark:text-amber-300"
            >
              Showing {layout.ordered.length}/{components.length + 1} nodes
            </button>
          )}
          <button
            type="button"
            onClick={() => setZoom((z) => Math.max(0.5, Number((z - 0.15).toFixed(2))))}
            className="rounded border border-slate-300 px-2 py-0.5 hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
            aria-label="Zoom out graph"
          >
            -
          </button>
          <span className="w-10 text-center font-mono">{Math.round(zoom * 100)}%</span>
          <button
            type="button"
            onClick={() => setZoom((z) => Math.min(2, Number((z + 0.15).toFixed(2))))}
            className="rounded border border-slate-300 px-2 py-0.5 hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
            aria-label="Zoom in graph"
          >
            +
          </button>
          <button
            type="button"
            onClick={() => setZoom(1)}
            className="rounded border border-slate-300 px-2 py-0.5 hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
          >
            Reset
          </button>
        </div>
      </div>

      {showAllHint && (
        <p className="border-b border-amber-200 bg-amber-50 px-4 py-2 text-xs text-amber-800 dark:border-amber-900 dark:bg-amber-950/40 dark:text-amber-200">
          Graph caps visual rendering at {MAX_NODES} BFS-closest nodes to keep SVG interaction responsive. Use the searchable table above to inspect all {components.length} components.
        </p>
      )}

      <div className="max-h-[540px] overflow-auto p-3">
        <svg
          width={layout.width * zoom}
          height={layout.height * zoom}
          viewBox={`0 0 ${layout.width} ${layout.height}`}
          role="img"
          aria-label="Interactive dependency graph"
          className="block"
        >
          {layout.visibleEdges.map((e, i) => {
            const a = layout.pos.get(e.parent)!;
            const b = layout.pos.get(e.child)!;
            const active = selectedKey && (e.parent === selectedKey || e.child === selectedKey);
            const midX = (a.x + b.x) / 2;
            return (
              <path
                key={`${e.parent}-${e.child}-${i}`}
                d={`M ${a.x + 105} ${a.y} C ${midX} ${a.y}, ${midX} ${b.y}, ${b.x - 105} ${b.y}`}
                fill="none"
                stroke={active ? '#0284c7' : '#94a3b8'}
                strokeOpacity={selectedKey ? (active ? 0.95 : 0.15) : 0.4}
                strokeWidth={active ? 2.2 : 1.2}
              />
            );
          })}
          {layout.ordered.map((k) => {
            const p = layout.pos.get(k)!;
            const item = layout.allComps.get(k)!;
            const isRoot = k === root.key;
            const color = isRoot ? ORIGIN_COLOR.root : ORIGIN_COLOR[item.origin];
            const isSel = selectedKey === k;
            const rawLabel = item.namespace ? `${item.namespace}/${item.name}` : item.name;
            const label = rawLabel.length > 30 ? `${rawLabel.slice(0, 29)}…` : rawLabel;
            return (
              <g
                key={k}
                transform={`translate(${p.x - 105}, ${p.y - 18})`}
                onClick={() => onSelect(isRoot ? null : item)}
                onKeyDown={(ev) => {
                  if (ev.key === 'Enter' || ev.key === ' ') {
                    ev.preventDefault();
                    onSelect(isRoot ? null : item);
                  }
                }}
                tabIndex={0}
                role="button"
                aria-label={`${rawLabel} ${item.version || 'unversioned'}`}
                className="cursor-pointer focus:outline-none"
              >
                <title>{`${rawLabel}${item.version ? `@${item.version}` : ''}`}</title>
                <rect
                  width="210"
                  height="36"
                  rx="7"
                  fill="currentColor"
                  className="text-white dark:text-slate-950"
                  stroke={isSel ? '#0284c7' : color}
                  strokeWidth={isSel ? 2.8 : 1.6}
                />
                <circle cx="13" cy="18" r="4.5" fill={color} />
                <text x="24" y="15" fontSize="11" fontWeight="600" fill="currentColor" className="text-slate-900 dark:text-slate-100">
                  {label}
                </text>
                <text x="24" y="28" fontSize="9.5" fill="currentColor" className="text-slate-500 dark:text-slate-400">
                  {item.version ? `@${item.version.slice(0, 16)}` : item.ecosystem}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
}
