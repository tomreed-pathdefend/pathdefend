import dagre from "@dagrejs/dagre";
import type { Node as RFNode, Edge as RFEdge } from "@xyflow/react";

export type LayoutType = "horizontal" | "vertical" | "force" | "radial" | "circle";

const NODE_W = 160;
const NODE_H = 60;

function dagreLayout(
  nodes: RFNode[],
  edges: RFEdge[],
  rankdir: "LR" | "TB"
): { nodes: RFNode[]; edges: RFEdge[] } {
  const g = new dagre.graphlib.Graph();
  g.setDefaultEdgeLabel(() => ({}));
  g.setGraph({ rankdir, ranksep: 80, nodesep: 60 });

  for (const n of nodes) {
    g.setNode(n.id, { width: NODE_W, height: NODE_H });
  }
  for (const e of edges) {
    g.setEdge(e.source, e.target);
  }

  dagre.layout(g);

  const laidOutNodes = nodes.map((n) => {
    const pos = g.node(n.id);
    return { ...n, position: { x: pos.x - NODE_W / 2, y: pos.y - NODE_H / 2 } };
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
      height: NODE_H,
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
