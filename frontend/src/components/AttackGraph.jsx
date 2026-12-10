import { useMemo } from 'react';

const COLUMN_ORDER = {
  actor: 0,
  access_control: 1,
  entry_point: 2,
  external_call: 3,
  state_var: 4,
  finding: 5,
};

const COLUMN_LABELS = [
  'Actors',
  'Access Controls',
  'Entry Points',
  'External / Ops',
  'State Vars',
  'Findings',
];

const NODE_STYLE = {
  actor: { fill: '#14132b', stroke: '#64748b', text: '#e2e8f0' },
  access_control: { fill: '#1b1838', stroke: '#a78bfa', text: '#ddd6fe' },
  entry_point: { fill: '#171c3a', stroke: '#7dd3fc', text: '#bae6fd' },
  external_call: { fill: '#261a2e', stroke: '#f59e0b', text: '#fde68a' },
  state_var: { fill: '#1d1b3f', stroke: '#818cf8', text: '#c7d2fe' },
  finding: { fill: '#2a1626', stroke: '#ef4444', text: '#fecaca' },
};

export default function AttackGraph({
  nodes = [],
  edges = [],
  activePath = null,
  selectedNodeId = null,
  onSelectNode,
}) {
  const layout = useMemo(() => {
    const groups = [[], [], [], [], [], []];
    nodes.forEach((n) => {
      const col = COLUMN_ORDER[n.node_type] ?? 2;
      groups[col].push(n);
    });

    const nonEmptyCols = groups
      .map((items, colIdx) => ({ colIdx, items }))
      .filter((g) => g.items.length > 0);

    const colWidth = 210;
    const nodeW = 166;
    const nodeH = 52;
    const rowGap = 76;
    const padX = 24;
    const padY = 48;

    const maxRows = Math.max(1, ...nonEmptyCols.map((g) => g.items.length));
    const width = Math.max(760, nonEmptyCols.length * colWidth + padX * 2);
    const height = Math.max(300, maxRows * rowGap + padY * 2);

    const positions = {};
    const headers = [];

    nonEmptyCols.forEach((group, visualColIdx) => {
      const x = padX + visualColIdx * colWidth;
      headers.push({ x: x + nodeW / 2, label: COLUMN_LABELS[group.colIdx] });
      const totalH = group.items.length * rowGap;
      const startY = (height - totalH) / 2 + 12;

      group.items.forEach((node, rowIdx) => {
        const y = startY + rowIdx * rowGap;
        positions[node.id] = { x, y, w: nodeW, h: nodeH, cx: x + nodeW / 2, cy: y + nodeH / 2 };
      });
    });

    return { width, height, positions, headers };
  }, [nodes]);

  const activeNodeSet = new Set(activePath?.node_sequence || []);
  const isEdgeHighlighted = (edge) => {
    if (!activePath?.node_sequence?.length) return false;
    const seq = activePath.node_sequence;
    for (let i = 0; i < seq.length - 1; i++) {
      if (seq[i] === edge.source && seq[i + 1] === edge.target) return true;
    }
    return activeNodeSet.has(edge.source) && activeNodeSet.has(edge.target);
  };

  if (!nodes.length) {
    return (
      <div className="p-8 rounded-xl border border-slate-800 bg-slate-950 text-center text-sm text-slate-400">
        No graph nodes available for this contract.
      </div>
    );
  }

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-950 overflow-x-auto">
      <svg
        width={layout.width}
        height={layout.height}
        viewBox={`0 0 ${layout.width} ${layout.height}`}
        className="block min-w-full"
      >
        <defs>
          <marker id="arrow-muted" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
            <path d="M0,1 L7,4 L0,7 Z" fill="#475569" />
          </marker>
          <marker id="arrow-active" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
            <path d="M0,1 L7,4 L0,7 Z" fill="#a78bfa" />
          </marker>
        </defs>

        {/* Column headers */}
        {layout.headers.map((h) => (
          <text
            key={h.label}
            x={h.x}
            y={24}
            textAnchor="middle"
            className="fill-slate-500 text-[10px] font-semibold uppercase tracking-wider"
          >
            {h.label}
          </text>
        ))}

        {/* Edges */}
        {edges.map((edge) => {
          const src = layout.positions[edge.source];
          const dst = layout.positions[edge.target];
          if (!src || !dst) return null;

          const x1 = src.x + src.w;
          const y1 = src.cy;
          const x2 = dst.x;
          const y2 = dst.cy;
          const dx = Math.max(40, Math.abs(x2 - x1) * 0.45);
          const d = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
          const highlighted = isEdgeHighlighted(edge);
          const dimmed = activePath && !highlighted;

          return (
            <g key={edge.id} opacity={dimmed ? 0.2 : 1}>
              <path
                d={d}
                fill="none"
                stroke={highlighted ? '#a78bfa' : '#475569'}
                strokeWidth={highlighted ? 2.2 : 1.3}
                markerEnd={highlighted ? 'url(#arrow-active)' : 'url(#arrow-muted)'}
              />
              <text
                x={(x1 + x2) / 2}
                y={(y1 + y2) / 2 - 4}
                textAnchor="middle"
                className="fill-slate-400 text-[9px] font-mono"
              >
                {edge.label}
              </text>
            </g>
          );
        })}

        {/* Nodes */}
        {nodes.map((node) => {
          const pos = layout.positions[node.id];
          if (!pos) return null;
          const style = NODE_STYLE[node.node_type] || NODE_STYLE.entry_point;
          const inActivePath = activeNodeSet.has(node.id);
          const isSelected = selectedNodeId === node.id;
          const dimmed = activePath && !inActivePath;
          const truncated =
            node.label.length > 20 ? `${node.label.slice(0, 19)}…` : node.label;

          return (
            <g
              key={node.id}
              onClick={() => onSelectNode && onSelectNode(node)}
              className="cursor-pointer"
              opacity={dimmed ? 0.35 : 1}
            >
              <rect
                x={pos.x}
                y={pos.y}
                width={pos.w}
                height={pos.h}
                rx={10}
                fill={style.fill}
                stroke={isSelected ? '#a78bfa' : inActivePath ? '#7dd3fc' : style.stroke}
                strokeWidth={isSelected || inActivePath ? 2.2 : 1.2}
              />
              <text
                x={pos.cx}
                y={pos.y + 22}
                textAnchor="middle"
                fill={style.text}
                className="text-[11px] font-semibold font-mono"
              >
                {truncated}
              </text>
              <text
                x={pos.cx}
                y={pos.y + 39}
                textAnchor="middle"
                className="fill-slate-400 text-[9px]"
              >
                {node.line_start > 1 ? `Line ${node.line_start}` : node.node_type.replace('_', ' ')}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
