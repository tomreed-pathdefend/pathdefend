"use client";
import { useEffect, useState, useCallback } from "react";
import {
  ReactFlow,
  Background,
  Controls,
  MiniMap,
  useNodesState,
  useEdgesState,
  useReactFlow,
  BaseEdge,
  EdgeLabelRenderer,
  getBezierPath,
  type Node as RFNode,
  type Edge as RFEdge,
  type NodeProps,
  type EdgeProps,
  Handle,
  Position,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { computeLayout, type LayoutType } from "./layouts";
import { getMitreTechnique, mitreUrl } from "@/lib/mitre";
import { type EntryAsset } from "@/lib/api";

export interface GraphNode {
  id: string;
  name: string;
  type: string;
  internet_facing: boolean;
  critical: boolean;
  severity: string;
  cvss_score: number;
  cves?: Array<{ cve: string; cvss: number; name: string }>;
  alerts?: Array<{ technique: string; category: string; severity: string }>;
  identities?: Array<{ display_name: string | null; groups: string[] }>;
}

export interface GraphEdge {
  source: string;
  target: string;
  type: string;
  protocols?: string[];
}

interface Props {
  nodes: GraphNode[];
  edges: GraphEdge[];
  highlightNodeIds?: string[];
  highlightEdges?: Array<{ source: string; target: string }>;
  onNodeClick?: (node: GraphNode) => void;
  onEdgeClick?: (edge: GraphEdge) => void;
  onPaneClick?: () => void;
  layout: LayoutType;
  colorMode?: "dark" | "light";
  showEdgeLabels?: boolean;
  entryNodeId?: string;
  entryAssets?: EntryAsset[];
  entryCount?: number;
  pathTechniques?: string[];
}

const NODE_COLORS: Record<string, string> = {
  EC2: "#3b82f6",
  VM: "#3b82f6",
  ComputeInstance: "#3b82f6",
  RDS: "#ef4444",
  SQLDatabase: "#ef4444",
  CloudSQL: "#ef4444",
  S3: "#f59e0b",
  BlobStorage: "#f59e0b",
  GCSBucket: "#f59e0b",
  Lambda: "#8b5cf6",
  FunctionApp: "#8b5cf6",
  CloudFunction: "#8b5cf6",
  CloudRun: "#8b5cf6",
  IAMRole: "#10b981",
  ManagedIdentity: "#10b981",
  ServiceAccount: "#10b981",
  Identity: "#8b5cf6",
  LoadBalancer: "#f97316",
  SecurityGroup: "#6b7280",
  KeyVault: "#ec4899",
};

const SEVERITY_BORDER: Record<string, string> = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#f59e0b",
  low: "#6b7280",
};

interface AttackNodeData {
  label: string;
  nodeType: string;
  severity: string;
  cvss_score: number;
  internet_facing: boolean;
  critical: boolean;
  highlighted: boolean;
  vuln_count: number;
  alert_count: number;
  cves: Array<{ cve: string; cvss: number; name: string }>;
  alerts: Array<{ technique: string; category: string; severity: string }>;
  identities: Array<{ display_name: string | null; groups: string[] }>;
  entry_assets: EntryAsset[];
  entry_count: number;
  [key: string]: unknown;
}

const TOOLTIP_STYLE: React.CSSProperties = {
  position: "absolute",
  bottom: "100%",
  left: 0,
  zIndex: 9999,
  minWidth: 230,
  maxWidth: 320,
  background: "#1a2233",
  border: "1px solid #374151",
  borderRadius: 8,
  padding: "8px 10px",
  boxShadow: "0 8px 24px rgba(0,0,0,0.7)",
  pointerEvents: "none",
  whiteSpace: "normal",
};

function AttackNode({ data, selected }: NodeProps) {
  const d = data as AttackNodeData;
  const [hoveredBadge, setHoveredBadge] = useState<"alerts" | "vulns" | "identity" | "entry_assets" | null>(null);
  const bg = NODE_COLORS[d.nodeType] ?? "#6b7280";

  // Selection priority: clicked (cyan) > path-highlighted (blue) > severity color
  const border = selected
    ? "#22d3ee"
    : d.highlighted
    ? "#60a5fa"
    : (SEVERITY_BORDER[d.severity] ?? "#6b7280");

  const boxShadow = selected
    ? "0 0 0 3px #22d3ee55"
    : d.highlighted
    ? "0 0 0 2px #60a5fa44"
    : undefined;

  const severityChip = (sev: string) => {
    const map: Record<string, { bg: string; color: string }> = {
      critical: { bg: "#7f1d1d", color: "#fca5a5" },
      high:     { bg: "#7c2d12", color: "#fdba74" },
      medium:   { bg: "#713f12", color: "#fde68a" },
      low:      { bg: "#1a3a2a", color: "#6ee7b7" },
    };
    const s = map[sev] ?? map.low;
    return (
      <span style={{ fontSize: 9, padding: "1px 4px", borderRadius: 3, background: s.bg, color: s.color, fontWeight: 600, flexShrink: 0 }}>
        {sev}
      </span>
    );
  };

  const cvssColor = (score: number) =>
    score >= 9 ? "#fca5a5" : score >= 7 ? "#fdba74" : "#fde68a";

  return (
    <div
      style={{
        width: 180,
        position: "relative",
        background: "var(--surface-2)",
        border: `2px solid ${border}`,
        borderRadius: 8,
        padding: "8px 10px",
        boxShadow,
        zIndex: hoveredBadge ? 1000 : undefined,
      }}
    >
      <Handle type="target" position={Position.Left} style={{ background: "var(--border)" }} />
      <Handle type="source" position={Position.Right} style={{ background: "var(--border)" }} />

      <div className="flex items-center justify-between gap-1 mb-1">
        <span style={{ fontSize: 10, fontWeight: 600, color: "#fff", background: bg, borderRadius: 4, padding: "1px 5px", flexShrink: 0 }}>
          {d.nodeType}
        </span>
        <div className="flex items-center gap-1">
          {d.internet_facing && <span title="Internet-facing" style={{ fontSize: 11 }}>🌐</span>}
          {d.critical && <span title="Critical target" style={{ fontSize: 11 }}>🛡</span>}
        </div>
      </div>

      <div
        style={{ fontSize: 11, color: (selected || d.highlighted) ? "var(--text-primary)" : "var(--text-secondary)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
        title={d.label}
      >
        {d.label}
      </div>

      {d.cvss_score > 0 && (
        <div style={{ fontSize: 10, color: "var(--text-secondary)", marginTop: 2 }}>
          CVSS {d.cvss_score}
        </div>
      )}

      {/* Badges row with hover tooltips */}
      <div style={{ display: "flex", gap: 6, marginTop: 5 }}>

        {/* Alerts badge */}
        <div
          onMouseEnter={() => setHoveredBadge("alerts")}
          onMouseLeave={() => setHoveredBadge(null)}
          style={{ position: "relative" }}
        >
          <span style={{
            fontSize: 10,
            color: d.alert_count > 0 ? "var(--node-alert-active)" : "var(--node-badge-inactive)",
            fontWeight: d.alert_count > 0 ? 600 : 400,
            cursor: "default",
            userSelect: "none",
            textDecoration: d.alert_count > 0 ? "underline dotted" : "none",
          }}>
            Alerts: {d.alert_count}
          </span>

          {hoveredBadge === "alerts" && (
            <div style={TOOLTIP_STYLE}>
              <div style={{ fontSize: 10, fontWeight: 700, color: "#f87171", marginBottom: 6, textTransform: "uppercase", letterSpacing: "0.05em" }}>
                Alerts ({d.alert_count})
              </div>
              {d.alert_count === 0 ? (
                <div style={{ fontSize: 10, color: "#6b7280" }}>No alerts detected</div>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                  {d.alerts.map((a, i) => (
                    <div key={i} style={{ display: "flex", alignItems: "center", gap: 5, flexWrap: "nowrap" }}>
                      {severityChip(a.severity)}
                      <a href={mitreUrl(a.technique)} target="_blank" rel="noopener noreferrer" style={{ fontSize: 10, color: "#fbbf24", fontFamily: "monospace", flexShrink: 0, textDecoration: "none" }} onMouseEnter={e => (e.currentTarget.style.textDecoration = "underline")} onMouseLeave={e => (e.currentTarget.style.textDecoration = "none")}>{a.technique}</a>
                      <span style={{ fontSize: 9, color: "#6b7280", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>· {a.category}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        <span style={{ fontSize: 10, color: "var(--border)" }}>·</span>

        {/* Vulns badge */}
        <div
          onMouseEnter={() => setHoveredBadge("vulns")}
          onMouseLeave={() => setHoveredBadge(null)}
          style={{ position: "relative" }}
        >
          <span style={{
            fontSize: 10,
            color: d.vuln_count > 0 ? "var(--node-vuln-active)" : "var(--node-badge-inactive)",
            fontWeight: d.vuln_count > 0 ? 600 : 400,
            cursor: "default",
            userSelect: "none",
            textDecoration: d.vuln_count > 0 ? "underline dotted" : "none",
          }}>
            Vulns: {d.vuln_count}
          </span>

          {hoveredBadge === "vulns" && (
            <div style={TOOLTIP_STYLE}>
              <div style={{ fontSize: 10, fontWeight: 700, color: "#fb923c", marginBottom: 6, textTransform: "uppercase", letterSpacing: "0.05em" }}>
                Vulnerabilities ({d.vuln_count})
              </div>
              {d.vuln_count === 0 ? (
                <div style={{ fontSize: 10, color: "#6b7280" }}>No vulnerabilities</div>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                  {d.cves.map((v, i) => (
                    <div key={i} style={{ display: "flex", alignItems: "center", gap: 5 }}>
                      <a href={`https://nvd.nist.gov/vuln/detail/${v.cve}`} target="_blank" rel="noopener noreferrer" style={{ fontSize: 9, fontFamily: "monospace", fontWeight: 700, color: "#60a5fa", flexShrink: 0, textDecoration: "none" }} onMouseEnter={e => (e.currentTarget.style.textDecoration = "underline")} onMouseLeave={e => (e.currentTarget.style.textDecoration = "none")}>{v.cve}</a>
                      <span style={{ fontSize: 9, padding: "1px 4px", borderRadius: 3, background: v.cvss >= 9 ? "#7f1d1d" : "#7c2d12", color: cvssColor(v.cvss), fontWeight: 600, flexShrink: 0 }}>
                        {v.cvss?.toFixed?.(1) ?? v.cvss}
                      </span>
                      <span style={{ fontSize: 9, color: "#9ca3af", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{v.name}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Identity badge — only shown for Identity-type nodes (AP-K12-005 entry) */}
      {d.identities.length > 0 && (
        <div
          onMouseEnter={() => setHoveredBadge("identity")}
          onMouseLeave={() => setHoveredBadge(null)}
          style={{ position: "relative", marginTop: 5 }}
        >
          <span style={{
            fontSize: 10, color: "#a78bfa", fontWeight: 600,
            cursor: "default", userSelect: "none", textDecoration: "underline dotted",
            display: "block", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap",
          }}>
            🔑 {d.identities[0].display_name ?? d.label}
          </span>

          {hoveredBadge === "identity" && (
            <div style={{ ...TOOLTIP_STYLE, minWidth: 200 }}>
              <div style={{ fontSize: 10, fontWeight: 700, color: "#a78bfa", marginBottom: 6, textTransform: "uppercase", letterSpacing: "0.05em" }}>
                AD Identity
              </div>
              {d.identities.map((id, i) => (
                <div key={i} style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                  {id.display_name && (
                    <div style={{ fontSize: 11, color: "#e5e7eb", fontWeight: 600 }}>{id.display_name}</div>
                  )}
                  {id.groups.length > 0 && (
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 3 }}>
                      {id.groups.map((g, gi) => {
                        const isDangerous = /domain admin|enterprise admin|schema admin/i.test(g);
                        return (
                          <span key={gi} style={{
                            fontSize: 9, padding: "1px 5px", borderRadius: 3,
                            background: isDangerous ? "#7f1d1d" : "#1e3a5f",
                            color: isDangerous ? "#fca5a5" : "#93c5fd",
                            fontWeight: isDangerous ? 700 : 400,
                          }}>
                            {g}
                          </span>
                        );
                      })}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Entry assets badge — shown on the entry node when a path is selected */}
      {d.entry_assets && d.entry_assets.length > 0 && (
        <div
          onMouseEnter={() => setHoveredBadge("entry_assets")}
          onMouseLeave={() => setHoveredBadge(null)}
          style={{ position: "relative", marginTop: 5 }}
        >
          <span style={{
            fontSize: 10, color: "#60a5fa", fontWeight: 600,
            cursor: "default", userSelect: "none", textDecoration: "underline dotted",
            display: "block", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap",
          }}>
            📱 {d.entry_count || d.entry_assets.length} device{(d.entry_count || d.entry_assets.length) !== 1 ? "s" : ""}
          </span>

          {hoveredBadge === "entry_assets" && (
            <div style={{ ...TOOLTIP_STYLE, minWidth: 220 }}>
              <div style={{ fontSize: 10, fontWeight: 700, color: "#60a5fa", marginBottom: 6, textTransform: "uppercase", letterSpacing: "0.05em" }}>
                Entry Assets ({d.entry_count || d.entry_assets.length})
                {d.entry_count > d.entry_assets.length && (
                  <span style={{ fontWeight: 400, color: "#6b7280", marginLeft: 4 }}>first {d.entry_assets.length}</span>
                )}
              </div>
              <div style={{ display: "flex", flexDirection: "column", gap: 3, maxHeight: 180, overflowY: "auto" }}>
                {d.entry_assets.map((a) => (
                  <div key={a.id} style={{ display: "flex", alignItems: "center", gap: 6 }}>
                    <span style={{ fontSize: 10, fontFamily: "monospace", color: "#e5e7eb", flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {a.name || a.id}
                    </span>
                    {a.ip_address && (
                      <span style={{ fontSize: 9, color: "#6b7280", fontFamily: "monospace", flexShrink: 0 }}>
                        {a.ip_address}
                      </span>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// ── TechniqueEdge — path-highlighted edge with MITRE hover tooltip ────────
function TechniqueEdge({
  id, sourceX, sourceY, targetX, targetY,
  sourcePosition, targetPosition, data, style, markerEnd,
}: EdgeProps) {
  const [edgePath, labelX, labelY] = getBezierPath({ sourceX, sourceY, sourcePosition, targetX, targetY, targetPosition });
  const techniques = ((data as Record<string, unknown>)?.techniques as string[]) ?? [];
  const [hovered, setHovered] = useState(false);

  return (
    <>
      <BaseEdge id={id} path={edgePath} style={style} markerEnd={markerEnd} />
      {techniques.length > 0 && (
        <EdgeLabelRenderer>
          <div
            className="nodrag nopan"
            style={{ position: "absolute", transform: `translate(-50%,-50%) translate(${labelX}px,${labelY}px)`, pointerEvents: "all", zIndex: 10 }}
            onMouseEnter={() => setHovered(true)}
            onMouseLeave={() => setHovered(false)}
          >
            {/* Technique badge */}
            <div style={{ background: "#1e3a5f", border: "1px solid #3b82f6", borderRadius: 4, padding: "2px 7px", fontSize: 10, color: "#93c5fd", fontFamily: "monospace", cursor: "default", userSelect: "none" as const, whiteSpace: "nowrap" as const }}>
              {techniques.slice(0, 2).join(" · ")}{techniques.length > 2 ? ` +${techniques.length - 2}` : ""}
            </div>
            {/* Hover tooltip — full MITRE details */}
            {hovered && (
              <div style={{ position: "absolute", bottom: "calc(100% + 6px)", left: "50%", transform: "translateX(-50%)", zIndex: 9999, minWidth: 280, maxWidth: 360, background: "#1a2233", border: "1px solid #374151", borderRadius: 8, padding: "10px 12px", boxShadow: "0 8px 24px rgba(0,0,0,0.8)", pointerEvents: "none" as const }}>
                <div style={{ fontSize: 10, fontWeight: 700, color: "#60a5fa", marginBottom: 8, textTransform: "uppercase" as const, letterSpacing: "0.05em" }}>
                  MITRE ATT&CK
                </div>
                {techniques.map((t, i) => {
                  const info = getMitreTechnique(t);
                  return (
                    <div key={t} style={{ marginBottom: i < techniques.length - 1 ? 10 : 0 }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 3 }}>
                        <span style={{ fontSize: 10, fontFamily: "monospace", fontWeight: 700, color: "#fbbf24" }}>{t}</span>
                        {info && <span style={{ fontSize: 9, padding: "1px 5px", borderRadius: 3, background: "#1e3a5f", color: "#93c5fd" }}>{info.tactic}</span>}
                      </div>
                      {info && (
                        <>
                          <div style={{ fontSize: 10, fontWeight: 600, color: "#e5e7eb", marginBottom: 2 }}>{info.name}</div>
                          <div style={{ fontSize: 9, color: "#9ca3af", lineHeight: 1.5 }}>{info.description}</div>
                        </>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
}

const nodeTypes = { attack: AttackNode };
const edgeTypes = { technique: TechniqueEdge };

/** Handles canvas zoom: zoom to specific path nodes, or fit all after layout recompute. */
function GraphZoomController({
  zoomTarget,
  fitAllVersion,
}: {
  zoomTarget: string[] | null;
  fitAllVersion: number;
}) {
  const { fitView } = useReactFlow();

  // Zoom to specific highlighted nodes when path selection changes
  useEffect(() => {
    if (!zoomTarget || zoomTarget.length === 0) return;
    const timer = setTimeout(() => {
      fitView({ nodes: zoomTarget.map((id) => ({ id })), padding: 0.3, duration: 400 });
    }, 50);
    return () => clearTimeout(timer);
  }, [zoomTarget, fitView]);

  // Fit all nodes after layout (re)computes — does NOT fire on highlight-only changes
  useEffect(() => {
    if (fitAllVersion === 0) return;
    const timer = setTimeout(() => {
      fitView({ padding: 0.2, duration: 400 });
    }, 50);
    return () => clearTimeout(timer);
  }, [fitAllVersion, fitView]);

  return null;
}

export default function AttackGraph({
  nodes,
  edges,
  highlightNodeIds = [],
  highlightEdges = [],
  onNodeClick,
  onEdgeClick,
  onPaneClick,
  layout,
  colorMode = "dark",
  showEdgeLabels = true,
  entryNodeId,
  entryAssets,
  entryCount,
  pathTechniques,
}: Props) {
  const [rfNodes, setRFNodes, onNodesChange] = useNodesState<RFNode>([]);
  const [rfEdges, setRFEdges, onEdgesChange] = useEdgesState<RFEdge>([]);
  const [computing, setComputing] = useState(false);
  const [zoomTarget, setZoomTarget] = useState<string[] | null>(null);
  const [layoutVersion, setLayoutVersion] = useState(0);
  const [fitAllVersion, setFitAllVersion] = useState(0);
  const [selectedEdgeKey, setSelectedEdgeKey] = useState<string | null>(null);

  // ── Effect 1: Recompute layout when graph data or layout type changes ──────
  // Does NOT depend on highlight state — prevents layout reset on path clicks.
  useEffect(() => {
    if (nodes.length === 0) return;
    setComputing(true);

    const rawNodes: RFNode[] = nodes.map((n) => ({
      id: n.id,
      type: "attack",
      position: { x: 0, y: 0 },
      data: {
        label: n.name,
        nodeType: n.type,
        severity: n.severity,
        cvss_score: n.cvss_score,
        internet_facing: n.internet_facing,
        critical: n.critical,
        highlighted: false,
        vuln_count: (n.cves ?? []).length,
        alert_count: (n.alerts ?? []).length,
        cves: n.cves ?? [],
        alerts: n.alerts ?? [],
        identities: n.identities ?? [],
        entry_assets: [],
        entry_count: 0,
        _original: n,
      },
    }));

    const rawEdges: RFEdge[] = edges.map((e, i) => ({
      id: `e-${i}-${e.source}-${e.target}`,
      source: e.source,
      target: e.target,
      label: showEdgeLabels && e.protocols && e.protocols.length > 0 ? e.protocols.join(" | ") : undefined,
      labelStyle: { fill: colorMode === "dark" ? "#6b7280" : "#4b5563", fontSize: 10, fontFamily: "monospace" },
      labelBgStyle: { fill: colorMode === "dark" ? "#111827" : "#ffffff", fillOpacity: 0.92 },
      labelBgPadding: [3, 4] as [number, number],
      animated: false,
      style: { stroke: "#374151", strokeWidth: 1 },
      markerEnd: { type: "arrowclosed" as const, color: "#374151" },
      data: { _original: e },
    }));

    computeLayout(layout, rawNodes, rawEdges)
      .then(({ nodes: ln, edges: le }) => {
        setRFNodes(ln);
        setRFEdges(le);
        setLayoutVersion((v) => v + 1); // triggers Effect 2 to re-apply highlights
        setFitAllVersion((v) => v + 1); // triggers GraphZoomController to fit all
      })
      .finally(() => setComputing(false));
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [nodes, edges, layout]); // NO highlight deps — path clicks don't reset layout

  // ── Effect 2: Update highlight styles without recomputing layout ───────────
  // Runs when path selection or edge selection changes, AND after layout completes
  // (via layoutVersion). Uses functional setRFNodes/setRFEdges so positions are
  // read from current state — preserving any user-dragged positions.
  useEffect(() => {
    const highlighted = new Set(highlightNodeIds);
    const highlightEdgeSet = new Set(highlightEdges.map((e) => `${e.source}|${e.target}`));

    setRFNodes((prev) =>
      prev.map((n) => ({
        ...n,
        data: {
          ...n.data,
          highlighted: highlighted.has(n.id),
          entry_assets: n.id === entryNodeId ? (entryAssets ?? []) : [],
          entry_count: n.id === entryNodeId ? (entryCount ?? 0) : 0,
        },
      }))
    );

    setRFEdges((prev) =>
      prev.map((e) => {
        const orig = (e.data as { _original?: GraphEdge } | undefined)?._original;
        const isPathH = highlighted.has(e.source) && highlighted.has(e.target);
        const isEdgeH = orig ? highlightEdgeSet.has(`${e.source}|${e.target}`) : false;
        const isSelected = selectedEdgeKey === `${e.source}|${e.target}`;
        const isH = isPathH || isEdgeH;

        // Priority: selected (cyan) > edge-highlighted (blue) > path-highlighted (red) > dim
        const stroke = isSelected
          ? "#22d3ee"
          : isEdgeH
          ? "#60a5fa"
          : isPathH
          ? "#ef4444"
          : "#374151";
        const strokeWidth = isSelected ? 3 : isH ? 2.5 : 1;
        const edgeLabel = showEdgeLabels && orig?.protocols?.length
          ? orig.protocols.join(" | ")
          : undefined;

        return {
          ...e,
          type: isEdgeH && pathTechniques?.length ? "technique" : undefined,
          label: edgeLabel,
          animated: isH || isSelected,
          data: { ...e.data, techniques: isEdgeH ? (pathTechniques ?? []) : [] },
          style: {
            stroke,
            strokeWidth,
            strokeDasharray: orig?.type === "HAS_ROLE" ? "4 3" : undefined,
          },
          labelStyle: {
            fill: (isEdgeH || isSelected)
              ? (colorMode === "dark" ? "#60a5fa" : "#2563eb")
              : (colorMode === "dark" ? "#6b7280" : "#4b5563"),
            fontSize: 10,
            fontFamily: "monospace",
          },
          markerEnd: { type: "arrowclosed" as const, color: stroke },
        };
      })
    );
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [highlightNodeIds, highlightEdges, selectedEdgeKey, layoutVersion, colorMode, showEdgeLabels, entryNodeId, entryAssets, entryCount, pathTechniques]);

  // ── Effect 3: Zoom to path nodes only when highlight CHANGES (not on layout) ─
  // Separate from Effect 2 so layout recomputes don't re-trigger zoom-to-path.
  const highlightKey = highlightNodeIds.join(",");
  useEffect(() => {
    setZoomTarget(highlightNodeIds.length > 0 ? [...highlightNodeIds] : null);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [highlightKey]);

  const handleNodeClick = useCallback(
    (_: React.MouseEvent, node: RFNode) => {
      setSelectedEdgeKey(null); // clear edge selection when node is clicked
      const orig = (node.data as AttackNodeData & { _original?: GraphNode })._original;
      if (orig) onNodeClick?.(orig);
    },
    [onNodeClick]
  );

  const handleEdgeClick = useCallback(
    (_: React.MouseEvent, edge: RFEdge) => {
      setSelectedEdgeKey(`${edge.source}|${edge.target}`);
      const orig = (edge.data as { _original?: GraphEdge } | undefined)?._original;
      if (orig) onEdgeClick?.(orig);
    },
    [onEdgeClick]
  );

  const handlePaneClick = useCallback(() => {
    setSelectedEdgeKey(null); // clear edge selection on background click
    onPaneClick?.();
  }, [onPaneClick]);

  const miniMapNodeColor = useCallback((node: RFNode) => {
    const d = node.data as AttackNodeData;
    return NODE_COLORS[d.nodeType] ?? "#6b7280";
  }, []);

  return (
    <div className="w-full h-full rounded-xl overflow-hidden relative" style={{ background: "var(--background)" }}>
      {computing && (
        <div
          className="absolute inset-0 flex items-center justify-center z-10 text-sm text-gray-500 dark:text-gray-400"
          style={{ background: "color-mix(in srgb, var(--background) 85%, transparent)" }}
        >
          Computing layout…
        </div>
      )}
      <ReactFlow
        nodes={rfNodes}
        edges={rfEdges}
        nodeTypes={nodeTypes}
        edgeTypes={edgeTypes}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        onNodeClick={handleNodeClick}
        onEdgeClick={handleEdgeClick}
        onPaneClick={handlePaneClick}
        fitView
        fitViewOptions={{ padding: 0.2 }}
        minZoom={0.1}
        maxZoom={2}
        colorMode={colorMode}
      >
        <Background color="var(--surface-2)" gap={20} />
        <Controls />
        <MiniMap nodeColor={miniMapNodeColor} maskColor="color-mix(in srgb, var(--background) 85%, transparent)" />
        <GraphZoomController zoomTarget={zoomTarget} fitAllVersion={fitAllVersion} />
      </ReactFlow>
    </div>
  );
}
