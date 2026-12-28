import { useMemo, useState } from 'react';
import { Minus, Plus, RotateCcw } from 'lucide-react';
import type { ComponentItem, DependencyEdge, Origin } from '../api';

interface Props {
  root: ComponentItem;
  components: ComponentItem[];
  edges: DependencyEdge[];
  onSelect: (comp: ComponentItem | null) => void;
  selectedKey?: string | null;
}

const ORIGIN_COLOR: Record<Origin | 'root', string> = {
  root: '#0f5f5c',
  first_party: '#067647',
  vendored: '#b45309',
  unmanaged: '#b42318',
  third_party: '#6b7280',
};

const MAX_NODES = 120;

export function DependencyGraph({ root, components, edges, onSelect, selectedKey }: Props) {
  const [zoom, setZoom] = useState(1);
  const [showAllHint, setShowAllHint] = useState(false);

  const layout = useMemo(() => {
    const allComps = new Map<string, ComponentItem>();
    allComps.set(root.key, root);
    for (const c of components) allComps.set(c.key, c);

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
    const rowH = 52;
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
    <div className="panel rounded-[6px] overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border)] bg-[var(--surface-subtle)] px-4 py-2 text-[11px]">
        <div className="flex flex-wrap items-center gap-4 text-[var(--ink-secondary)]">
          {([
            ['root', 'Root'],
            ['first_party', 'First-party'],
            ['third_party', 'Third-party'],
            ['vendored', 'Vendored'],
            ['unmanaged', 'Unmanaged'],
          ] as const).map(([k, label]) => (
            <span key={k} className="inline-flex items-center gap-1.5">
              <span className="h-2.5 w-1 rounded-[1px]" style={{ backgroundColor: ORIGIN_COLOR[k] }} />
              {label}
            </span>
          ))}
        </div>
        <div className="flex items-center gap-1.5">
          {layout.truncated && (
            <button
              type="button"
              onClick={() => setShowAllHint((v) => !v)}
              className="mr-1 rounded-[4px] border px-2 py-0.5 font-mono text-[10px]"
              style={{
                borderColor: 'var(--warn-border)',
                backgroundColor: 'var(--warn-soft)',
                color: 'var(--warn)',
              }}
            >
              {layout.ordered.length}/{components.length + 1} nodes
            </button>
          )}
          <button
            type="button"
            onClick={() => setZoom((z) => Math.max(0.5, Number((z - 0.15).toFixed(2))))}
            className="btn-secondary inline-flex h-6 w-6 items-center justify-center rounded-[4px]"
            aria-label="Zoom out graph"
          >
            <Minus className="h-3 w-3" />
          </button>
          <span className="tabular w-10 text-center font-mono text-[11px] text-[var(--ink-secondary)]">
            {Math.round(zoom * 100)}%
          </span>
          <button
            type="button"
            onClick={() => setZoom((z) => Math.min(2, Number((z + 0.15).toFixed(2))))}
            className="btn-secondary inline-flex h-6 w-6 items-center justify-center rounded-[4px]"
            aria-label="Zoom in graph"
          >
            <Plus className="h-3 w-3" />
          </button>
          <button
            type="button"
            onClick={() => setZoom(1)}
            className="btn-secondary inline-flex h-6 items-center gap-1 rounded-[4px] px-2 text-[11px]"
            aria-label="Reset zoom"
          >
            <RotateCcw className="h-3 w-3" />
            Reset
          </button>
        </div>
      </div>

      {showAllHint && (
        <p
          className="border-b px-4 py-2 text-xs"
          style={{
            borderColor: 'var(--warn-border)',
            backgroundColor: 'var(--warn-soft)',
            color: 'var(--warn)',
          }}
        >
          Graph caps rendering at {MAX_NODES} BFS-closest nodes to keep SVG interaction responsive. Use the Inventory tab to inspect all {components.length} components.
        </p>
      )}

      <div className="graph-canvas max-h-[560px] overflow-auto bg-[var(--bg)] p-4">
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
                d={`M ${a.x + 106} ${a.y} C ${midX} ${a.y}, ${midX} ${b.y}, ${b.x - 106} ${b.y}`}
                fill="none"
                stroke={active ? 'var(--accent)' : 'var(--graph-edge)'}
                strokeOpacity={selectedKey ? (active ? 1 : 0.14) : 0.55}
                strokeWidth={active ? 1.8 : 1.1}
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
            const label = rawLabel.length > 26 ? `${rawLabel.slice(0, 25)}…` : rawLabel;
            return (
              <g
                key={k}
                transform={`translate(${p.x - 106}, ${p.y - 18})`}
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
                  width="212"
                  height="36"
                  rx="4"
                  fill="var(--surface)"
                  stroke={isSel ? 'var(--accent)' : 'var(--border-strong)'}
                  strokeWidth={isSel ? 2 : 1}
                />
                <rect x="0" y="0" width="4" height="36" rx="1" fill={color} />
                <text
                  x="13"
                  y="15"
                  fontSize="11"
                  fontWeight="500"
                  fill="var(--ink)"
                  style={{ fontFamily: '"IBM Plex Mono", ui-monospace, monospace' }}
                >
                  {label}
                </text>
                <text
                  x="13"
                  y="28"
                  fontSize="9.5"
                  fill="var(--ink-muted)"
                  style={{ fontFamily: '"IBM Plex Mono", ui-monospace, monospace' }}
                >
                  {item.version ? item.version.slice(0, 22) : item.ecosystem}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
}
