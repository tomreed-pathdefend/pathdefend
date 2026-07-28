import dagre from "@dagrejs/dagre";
import type { Node as RFNode, Edge as RFEdge } from "@xyflow/react";

export type LayoutType = "horizontal" | "vertical" | "force" | "radial" | "circle";

const NODE_W = 160;

// Matches the AttackNode card in AttackGraph.tsx: padding + type/icon row +
// label row + the always-present Alerts/Vulns row.
const BASE_NODE_H = 74;
// Extra rows AttackNode conditionally renders, each `marginTop: 5` + one text line.
const CVSS_ROW_H = 16;
const IDENTITY_ROW_H = 19;
const ENTRY_ASSETS_ROW_H = 19;

function estimateNodeHeight(data: unknown): number {
  const d = (data ?? {}) as {
    cvss_score?: number;
    identities?: unknown[];
    entry_assets?: unknown[];
  };
  let h = BASE_NODE_H;
  if ((d.cvss_score ?? 0) > 0) h += CVSS_ROW_H;
  if (Array.isArray(d.identities) && d.identities.length > 0) h += IDENTITY_ROW_H;
  if (Array.isArray(d.entry_assets) && d.entry_assets.length > 0) h += ENTRY_ASSETS_ROW_H;
  return h;
}

function dagreLayout(
  nodes: RFNode[],
  edges: RFEdge[],
  rankdir: "LR" | "TB"
): { nodes: RFNode[]; edges: RFEdge[] } {
  const g = new dagre.graphlib.Graph();
  g.setDefaultEdgeLabel(() => ({}));
  g.setGraph({ rankdir, ranksep: 80, nodesep: 60 });

  const heights = new Map<string, number>();
  for (const n of nodes) {
    const height = estimateNodeHeight(n.data);
    heights.set(n.id, height);
    g.setNode(n.id, { width: NODE_W, height });
  }
  for (const e of edges) {
    g.setEdge(e.source, e.target);
  }

  dagre.layout(g);

  const laidOutNodes = nodes.map((n) => {
    const pos = g.node(n.id);
    const height = heights.get(n.id) ?? BASE_NODE_H;
    return { ...n, position: { x: pos.x - NODE_W / 2, y: pos.y - height / 2 } };
  });

  return { nodes: laidOutNodes, edges };
}

async function elkLayout(
  nodes: RFNode[],
  edges: RFEdge[],
  algorithm: string
): Promise<{ nodes: RFNode[]; edges: RFEdge[] }> {
  // Dynamic import to avoid SSR issues
  const ELK = (await import("elkjs/lib/elk.bundled.js")).default;
  const elk = new ELK();

  const graph = {
    id: "root",
    layoutOptions: {
      "elk.algorithm": algorithm,
      "elk.force.iterations": "300",
    },
    children: nodes.map((n) => ({
      id: n.id,
      width: NODE_W,
      height: estimateNodeHeight(n.data),
    })),
    edges: edges.map((e) => ({
      id: e.id,
      sources: [e.source],
      targets: [e.target],
    })),
  };

  const result = await elk.layout(graph);

  const laidOutNodes = nodes.map((n) => {
    const child = result.children?.find((c) => c.id === n.id);
    return {
      ...n,
      position: {
        x: (child?.x ?? 0),
        y: (child?.y ?? 0),
      },
    };
  });

  return { nodes: laidOutNodes, edges };
}

function circleLayout(
  nodes: RFNode[],
  edges: RFEdge[]
): { nodes: RFNode[]; edges: RFEdge[] } {
  const n = nodes.length;
  if (n === 0) return { nodes, edges };

  const r = Math.max(200, n * 40);
  const laidOutNodes = nodes.map((node, i) => {
    const angle = (2 * Math.PI * i) / n - Math.PI / 2;
    return {
      ...node,
      position: {
        x: r * Math.cos(angle) + r,
        y: r * Math.sin(angle) + r,
      },
    };
  });

  return { nodes: laidOutNodes, edges };
}

export async function computeLayout(
  type: LayoutType,
  nodes: RFNode[],
  edges: RFEdge[]
): Promise<{ nodes: RFNode[]; edges: RFEdge[] }> {
  if (nodes.length === 0) return { nodes, edges };

  switch (type) {
    case "horizontal":
      return dagreLayout(nodes, edges, "LR");
    case "vertical":
      return dagreLayout(nodes, edges, "TB");
    case "force":
      return elkLayout(nodes, edges, "org.eclipse.elk.force");
    case "radial":
      return elkLayout(nodes, edges, "org.eclipse.elk.radial");
    case "circle":
      return circleLayout(nodes, edges);
  }
}
