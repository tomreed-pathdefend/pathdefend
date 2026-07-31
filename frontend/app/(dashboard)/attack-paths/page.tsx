"use client";
import { useState, useEffect, useRef, useCallback, useMemo, Suspense } from "react";
import { useSearchParams } from "next/navigation";
import Link from "next/link";
import { GitBranch, AlertTriangle, Filter, ChevronRight, PanelLeftClose, PanelLeftOpen, ChevronLeft, ChevronsLeft, ChevronsRight, Calendar, ExternalLink, RefreshCw, Loader2 } from "lucide-react";
import { api, type Scan, type DailySnapshotDetail, type AttackPathSummary, type TenantAsset, type PathRecommendation, type NarrativeStreamRequest } from "@/lib/api";
import { getMitreTechnique, mitreUrl } from "@/lib/mitre";
import DatePageNav from "@/components/DatePageNav";
import dynamic from "next/dynamic";
import type { LayoutType } from "@/components/graph/layouts";
import { useTheme } from "@/lib/theme";

const AttackGraph = dynamic(() => import("@/components/graph/AttackGraph"), { ssr: false });

const LAYOUTS: { value: LayoutType; label: string }[] = [
  { value: "horizontal", label: "Horizontal" },
  { value: "vertical",   label: "Vertical"   },
  { value: "force",      label: "Force"       },
  { value: "circle",     label: "Circle"      },
];

interface GraphNode {
  id: string;
  name: string;
  type: string;
  fqdn?: string;
  ip_address?: string;
  internet_facing: boolean;
  critical: boolean;
  severity: string;
  cvss_score: number;
  provider?: string;
  metadata?: Record<string, unknown>;
  cves?: Array<{ cve: string; cvss: number; name: string }>;
  alerts?: Array<{ technique: string; category: string; severity: string }>;
  identities?: Array<{ display_name: string | null; groups: string[] }>;
}

interface GraphEdge {
  source: string;
  target: string;
  type: string;
  protocols?: string[];
}

interface AttackPath {
  node_ids: string[];
  severity: string;
  techniques: string[];
  entry: string;
  target: string;
  target_blast_radius?: number;
}

interface GraphData {
  scan_id: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
  paths: AttackPath[];
}

const severityConfig: Record<string, { color: string; bg: string; border: string }> = {
  critical: { color: "text-red-700 dark:text-red-400", bg: "bg-red-100 dark:bg-red-600/10", border: "border-red-400 dark:border-red-600/30" },
  high:     { color: "text-orange-700 dark:text-orange-400", bg: "bg-orange-100 dark:bg-orange-600/10", border: "border-orange-400 dark:border-orange-600/30" },
  medium:   { color: "text-yellow-700 dark:text-yellow-400", bg: "bg-yellow-100 dark:bg-yellow-600/10", border: "border-yellow-400 dark:border-yellow-600/30" },
  low:      { color: "text-green-700 dark:text-green-400", bg: "bg-green-100 dark:bg-green-600/10", border: "border-green-400 dark:border-green-600/30" },
};

function CvssChip({ cvss }: { cvss: number }) {
  const cls =
    cvss >= 9.0 ? "bg-red-600/20 text-red-400 border-red-600/40" :
    cvss >= 7.0 ? "bg-orange-600/20 text-orange-400 border-orange-600/40" :
    cvss >= 4.0 ? "bg-yellow-600/20 text-yellow-400 border-yellow-600/40" :
                  "bg-blue-600/20 text-blue-400 border-blue-600/40";
  const label =
    cvss >= 9.0 ? "Critical" :
    cvss >= 7.0 ? "High" :
    cvss >= 4.0 ? "Medium" : "Low";
  return (
    <span className={`text-xs px-1.5 py-0.5 rounded border font-mono font-semibold ${cls}`}>
      {cvss?.toFixed?.(1) ?? cvss} {label}
    </span>
  );
}

function NodeDetailPanel({ node, graphData, onClose, severityConfig }: {
  node: GraphNode;
  graphData: GraphData | null;
  onClose: () => void;
  severityConfig: Record<string, { color: string; bg: string; border: string }>;
}) {
  const sc = severityConfig[node.severity] ?? severityConfig.low;
  return (
    <div className="p-5 overflow-y-auto h-full space-y-5">
      {/* Node header */}
      <div className="flex items-start justify-between">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <span className="font-semibold text-gray-900 dark:text-white text-sm">{node.name}</span>
            <span className={`text-xs px-1.5 py-0.5 rounded border font-medium ${sc.color} ${sc.bg} ${sc.border}`}>{node.severity}</span>
          </div>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs text-gray-500">
            <span>{node.type}</span>
            {node.ip_address && <span className="font-mono">{node.ip_address}</span>}
            {node.fqdn && <span>{node.fqdn}</span>}
            {node.internet_facing && <span className="text-orange-600 dark:text-orange-400">Internet-facing</span>}
            {node.critical && <span className="text-red-600 dark:text-red-400">Critical target</span>}
            {node.provider && <span>{node.provider}</span>}
          </div>
        </div>
        <button onClick={onClose} className="text-gray-500 dark:text-gray-600 hover:text-gray-700 dark:hover:text-gray-300 transition-colors text-xl leading-none ml-3 flex-shrink-0">×</button>
      </div>

      {/* CVEs — full width, card per CVE */}
      <div>
        <div className="text-xs font-semibold text-gray-500 dark:text-gray-400 uppercase tracking-wide mb-2">
          Vulnerabilities ({node.cves?.length ?? 0})
        </div>
        {!node.cves || node.cves.length === 0 ? (
          <div className="text-xs text-gray-500 dark:text-gray-600">No vulnerabilities found on this node.</div>
        ) : (
          <div className="space-y-2">
            {node.cves.map((v) => (
              <div key={v.cve} className="rounded-lg border border-gray-200 dark:border-gray-700 bg-gray-50 dark:bg-gray-800/60 p-3">
                {/* CVE ID + CVSS score */}
                <div className="flex items-center justify-between gap-2 mb-1">
                  <a
                    href={`https://nvd.nist.gov/vuln/detail/${v.cve}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="flex items-center gap-1 font-mono text-xs font-bold text-blue-600 dark:text-blue-400 hover:text-blue-500 dark:hover:text-blue-300 transition-colors"
                  >
                    {v.cve}
                    <ExternalLink size={10} className="flex-shrink-0" />
                  </a>
                  <CvssChip cvss={v.cvss} />
                </div>
                {/* Description */}
                {v.name && (
                  <div className="text-xs text-gray-600 dark:text-gray-300 leading-relaxed">{v.name}</div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Alerts — full width */}
      <div>
        <div className="text-xs font-semibold text-gray-500 dark:text-gray-400 uppercase tracking-wide mb-2">
          Alerts ({node.alerts?.length ?? 0})
        </div>
        {!node.alerts || node.alerts.length === 0 ? (
          <div className="text-xs text-gray-500 dark:text-gray-600">No alerts detected on this node.</div>
        ) : (
          <div className="space-y-2">
            {node.alerts.map((a, i) => {
              const info = getMitreTechnique(a.technique);
              const severityDot: Record<string, string> = {
                critical: "bg-red-500", high: "bg-orange-500",
                medium: "bg-yellow-500", low: "bg-blue-500",
              };
              return (
                <div key={i} className="rounded-lg border border-gray-200 dark:border-gray-700 bg-gray-50 dark:bg-gray-800/60 p-3">
                  <div className="flex items-center gap-2 mb-1">
                    <span className={`w-2 h-2 rounded-full flex-shrink-0 ${severityDot[(a.severity || "").toLowerCase()] ?? "bg-gray-400"}`} />
                    <a href={mitreUrl(a.technique)} target="_blank" rel="noopener noreferrer" className="font-mono text-xs font-bold text-blue-700 dark:text-blue-400 hover:underline underline-offset-2 transition-colors">{a.technique}</a>
                    <span className="text-xs px-1.5 py-0.5 rounded bg-gray-200 dark:bg-gray-700 text-gray-600 dark:text-gray-400">{a.category || (info?.tactic ?? "")}</span>
                  </div>
                  {info ? (
                    <>
                      <div className="text-xs font-semibold text-gray-900 dark:text-gray-100 mb-0.5">{info.name}</div>
                      <div className="text-xs text-gray-500 dark:text-gray-400 leading-relaxed">{info.description}</div>
                    </>
                  ) : (
                    <div className="text-xs text-gray-500">{a.category}</div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Identities */}
      {node.identities && node.identities.length > 0 && (
        <div>
          <div className="text-xs font-semibold text-gray-500 dark:text-gray-400 uppercase tracking-wide mb-2">
            Identities ({node.identities.length})
          </div>
          <div className="space-y-1.5">
            {node.identities.map((id, i) => (
              <div key={i} className="rounded-lg border border-gray-200 dark:border-gray-700 bg-gray-50 dark:bg-gray-800/60 p-2.5">
                <div className="text-xs font-medium text-gray-800 dark:text-gray-200 mb-0.5">{id.display_name ?? "Unknown"}</div>
                {id.groups.length > 0 && (
                  <div className="flex flex-wrap gap-1 mt-1">
                    {id.groups.map((g, gi) => (
                      <span key={gi} className="text-xs px-1.5 py-0.5 rounded bg-gray-200 dark:bg-gray-700 text-gray-600 dark:text-gray-400">{g}</span>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function EdgeDetailPanel({ edge, graphData, onClose, severityConfig }: {
  edge: GraphEdge;
  graphData: GraphData | null;
  onClose: () => void;
  severityConfig: Record<string, { color: string; bg: string; border: string }>;
}) {
  const srcNode = graphData?.nodes.find(n => n.id === edge.source);
  const tgtNode = graphData?.nodes.find(n => n.id === edge.target);
  const throughPaths = graphData?.paths.filter(p => {
    const ids = p.node_ids;
    for (let i = 0; i < ids.length - 1; i++) {
      if (ids[i] === edge.source && ids[i + 1] === edge.target) return true;
    }
    return false;
  }) ?? [];

  return (
    <div className="p-5 overflow-y-auto h-full space-y-4">
      <div className="flex items-start justify-between">
        <div className="flex items-center gap-2 text-sm min-w-0">
          <span className="text-gray-700 dark:text-gray-300 font-medium truncate">{srcNode?.name ?? edge.source}</span>
          <span className="text-gray-500 dark:text-gray-600 flex-shrink-0">→</span>
          <span className="text-gray-700 dark:text-gray-300 font-medium truncate">{tgtNode?.name ?? edge.target}</span>
        </div>
        <button onClick={onClose} className="text-gray-500 dark:text-gray-600 hover:text-gray-700 dark:hover:text-gray-300 transition-colors text-xl leading-none ml-3">×</button>
      </div>

      {/* Protocols */}
      <div>
        <div className="text-xs text-gray-500 uppercase mb-2">Protocols</div>
        {!edge.protocols || edge.protocols.length === 0 ? (
          <div className="text-xs text-gray-500 dark:text-gray-600">Unknown</div>
        ) : (
          <div className="flex flex-wrap gap-1.5">
            {edge.protocols.map((p) => (
              <span key={p} className="text-xs font-mono bg-white dark:bg-gray-800 border border-gray-300 dark:border-gray-700 text-gray-700 dark:text-gray-300 px-2 py-1 rounded">{p}</span>
            ))}
          </div>
        )}
      </div>

      {/* Paths through this edge */}
      {throughPaths.length > 0 && (
        <div>
          <div className="text-xs text-gray-500 uppercase mb-2">Attack paths ({throughPaths.length})</div>
          <div className="space-y-1">
            {throughPaths.map((p, i) => {
              const sc = severityConfig[p.severity] ?? severityConfig.low;
              return (
                <div key={i} className="flex items-center gap-2 text-xs">
                  <span className={`px-1.5 py-0.5 rounded border font-medium flex-shrink-0 ${sc.color} ${sc.bg} ${sc.border}`}>{p.severity}</span>
                  <span className="text-gray-500 dark:text-gray-400 truncate">{p.entry} → {p.target}</span>
                </div>
              );
            })}
          </div>
        </div>
      )}

    </div>
  );
}

// ── Shared display helpers (module-level, used by both SnapshotView and AttackPathsInner) ──

function blastBadge(br: number) {
  if (br <= 0) return null;
  const color = br >= 5 ? "text-red-400" : br >= 2 ? "text-orange-400" : "text-yellow-400";
  return (
    <span className={`text-xs font-mono ${color}`} title={`${br} critical node${br !== 1 ? "s" : ""} reachable from this target`}>
      ⊕{br}
    </span>
  );
}

// Hop count = edges from entry to target = 1 + intermediate nodes in between.
function pathHopCount(path: { intermediate_nodes?: string[] }): number {
  return 1 + (path.intermediate_nodes?.length ?? 0);
}

function hopBadge(hops: number) {
  return (
    <span
      className="text-xs px-1.5 py-0.5 rounded border font-mono text-gray-500 dark:text-gray-400 border-gray-300 dark:border-gray-700 flex-shrink-0"
      title={`${hops} hop${hops !== 1 ? "s" : ""} from entry to target`}
    >
      {hops}-hop
    </span>
  );
}

function RecommendationsPanel({ recommendations }: { recommendations?: PathRecommendation[] }) {
  if (!recommendations || recommendations.length === 0) return null;

  const catConfig: Record<string, { label: string; dot: string; border: string; bg: string }> = {
    entry:  { label: "Fix Entry",     dot: "bg-red-500",   border: "border-red-200 dark:border-red-800/50",    bg: "bg-red-50 dark:bg-red-900/10" },
    path:   { label: "Cut the Path",  dot: "bg-amber-500", border: "border-amber-200 dark:border-amber-800/50", bg: "bg-amber-50 dark:bg-amber-900/10" },
    target: { label: "Harden Target", dot: "bg-green-500", border: "border-green-200 dark:border-green-800/50", bg: "bg-green-50 dark:bg-green-900/10" },
  };

  return (
    <div className="mt-5 pt-5 border-t border-gray-200 dark:border-gray-700">
      <div className="text-xs text-gray-500 uppercase font-medium tracking-wide mb-3">
        Recommended Actions
      </div>
      <div className="space-y-2">
        {recommendations.map((rec) => {
          const cfg = catConfig[rec.category] ?? catConfig.target;
          return (
            <div key={rec.category} className={`rounded-lg border p-3 ${cfg.border} ${cfg.bg}`}>
              <div className="flex items-center gap-2 mb-1">
                <span className={`w-2 h-2 rounded-full flex-shrink-0 ${cfg.dot}`} />
                <span className="text-xs font-semibold text-gray-500 dark:text-gray-400 uppercase tracking-wide flex-shrink-0">{cfg.label}</span>
                {rec.grant_note && (
                  <span className="ml-auto text-xs px-1.5 py-0.5 rounded bg-blue-100 dark:bg-blue-900/30 text-blue-700 dark:text-blue-400 border border-blue-200 dark:border-blue-700/40">
                    Grant eligible
                  </span>
                )}
              </div>
              <div className="text-xs font-medium text-gray-800 dark:text-gray-200 mb-0.5 leading-snug">{rec.title}</div>
              <div className="text-xs text-gray-500 dark:text-gray-400 leading-relaxed">{rec.action}</div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function SnapshotView({ dateStr, onDateChange }: { dateStr: string; onDateChange: (d: string) => void }) {
  const [snapshot, setSnapshot] = useState<DailySnapshotDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [recalculating, setRecalculating] = useState(false);
  const [selectedPath, setSelectedPath] = useState<AttackPathSummary | null>(null);
  const [snapshotView, setSnapshotView] = useState<"list" | "graph">("graph");
  const [snapshotLayout, setSnapshotLayout] = useState<LayoutType>("horizontal");
  const [availableDates, setAvailableDates] = useState<string[]>([]);
  const [nodeVulns, setNodeVulns] = useState<Map<string, Array<{ cve: string; cvss: number; name: string }>>>(new Map());
  const [nodeAlerts, setNodeAlerts] = useState<Map<string, Array<{ technique: string; category: string; severity: string }>>>(new Map());
  const [nodeIdentities, setNodeIdentities] = useState<Map<string, { display_name: string | null; groups: string[] }>>(new Map());
  // Map of "srcBaseName|tgtBaseName" -> protocols[]
  const [edgeProtocols, setEdgeProtocols] = useState<Map<string, string[]>>(new Map());
  // Keys of paths highlighted by a node/edge click (pattern_id|entry|target)
  const [snapHighlightedPathKeys, setSnapHighlightedPathKeys] = useState<Set<string>>(new Set());
  const [snapLeftWidth, setSnapLeftWidth] = useState(280);
  const [snapRightWidth, setSnapRightWidth] = useState(300);
  const [snapLeftCollapsed, setSnapLeftCollapsed] = useState(false);
  const [snapRightCollapsed, setSnapRightCollapsed] = useState(false);
  const [snapSelectedNode, setSnapSelectedNode] = useState<GraphNode | null>(null);
  const [snapSelectedEdge, setSnapSelectedEdge] = useState<GraphEdge | null>(null);
  const [showAllSnapPaths, setShowAllSnapPaths] = useState(false);

  // ── Narrative state ──────────────────────────────────────────────────────
  type NarrativeStep = { role: string; headline: string; body: string };
  type NarrativeStatus = "idle" | "loading" | "streaming" | "done" | "error";
  const [narrativeStatus, setNarrativeStatus] = useState<NarrativeStatus>("idle");
  const [narrativeSteps, setNarrativeSteps] = useState<NarrativeStep[]>([]);
  const [narrativeBoardBrief, setNarrativeBoardBrief] = useState("");
  const [narrativeGrantNote, setNarrativeGrantNote] = useState("");
  const [narrativeError, setNarrativeError] = useState("");
  const [rightPaneMode, setRightPaneMode] = useState<"detail" | "narrative">("detail");
  // Track which path the narrative was generated for (so we reset on path change)
  const narrativePathKeyRef = useRef<string>("");
  const snapIsDraggingLeft = useRef(false);
  const snapIsDraggingRight = useRef(false);
  const snapDragStartX = useRef(0);
  const snapDragStartWidth = useRef(0);
  const { theme } = useTheme();
  const colorMode = theme === "dark" ? "dark" as const : "light" as const;

  const severityOrder: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };

  const riskBadge = (score: number) => {
    const color =
      score >= 80 ? "bg-red-500/20 text-red-400 border-red-500/30" :
      score >= 60 ? "bg-orange-500/20 text-orange-400 border-orange-500/30" :
      score >= 40 ? "bg-yellow-500/20 text-yellow-400 border-yellow-500/30" :
                    "bg-gray-600/20 text-gray-400 border-gray-600/30";
    return (
      <span className={`text-xs px-1.5 py-0.5 rounded border font-mono ${color}`}>
        {Math.round(score)}
      </span>
    );
  };

  // Strip domain suffix and lowercase for fuzzy hostname matching.
  // IP addresses (digits-only first segment) are returned whole to avoid "10" matching everything.
  const baseName = (s: string) => {
    const str = (s || "").toLowerCase();
    const first = str.split(".")[0];
    return /^\d+$/.test(first) ? str : first;
  };

  // Load all available snapshot dates once
  useEffect(() => {
    api.getDailySnapshots(365)
      .then((snaps) => {
        const dates = snaps.filter((s) => s.attack_path_count > 0).map((s) => s.snapshot_date).sort();
        setAvailableDates(dates);
        // If current dateStr has no snapshot, jump to the most recent one
        if (dates.length > 0 && !dates.includes(dateStr)) {
          onDateChange(dates[dates.length - 1]);
        }
      })
      .catch(() => {});
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (!dateStr) return;
    setLoading(true);
    setError("");
    setSnapshot(null);
    setSelectedPath(null);
    api.getDailySnapshot(dateStr)
      .then(setSnapshot)
      .catch(() => setError(`No snapshot found for ${dateStr}.`))
      .finally(() => setLoading(false));
  }, [dateStr]);

  // Fetch per-node vuln, alert, and identity data for the snapshot date
  useEffect(() => {
    if (!dateStr) return;

    // Fetch all identity pages (API caps at 200/page)
    const fetchAllIdentities = async () => {
      const allItems: TenantAsset[] = [];
      let page = 1;
      while (true) {
        const r = await api.getAssets({ type: "Identity", date_from: dateStr, date_to: dateStr, limit: 200, page });
        allItems.push(...r.items);
        if (allItems.length >= r.total || r.items.length < 200) break;
        page++;
      }
      return allItems;
    };

    Promise.all([
      api.getVulnerabilities({ date_from: dateStr, date_to: dateStr }),
      api.getAlerts({ date_from: dateStr, date_to: dateStr }),
      fetchAllIdentities(),
    ]).then(([vr, ar, identityItems]) => {
      const vm = new Map<string, Array<{ cve: string; cvss: number; name: string }>>();
      for (const v of vr.items) {
        const key = baseName(v.asset_name ?? "");
        if (!key) continue;
        if (!vm.has(key)) vm.set(key, []);
        if (v.cve) vm.get(key)!.push({ cve: v.cve, cvss: v.cvss_score ?? 0, name: v.name ?? v.cve });
      }
      setNodeVulns(vm);

      const am = new Map<string, Array<{ technique: string; category: string; severity: string }>>();
      for (const a of ar.items) {
        const key = baseName(a.asset_name ?? "");
        if (!key) continue;
        if (!am.has(key)) am.set(key, []);
        if (a.mitre_technique) am.get(key)!.push({ technique: a.mitre_technique, category: a.category ?? "", severity: a.severity ?? "medium" });
      }
      setNodeAlerts(am);

      // Identity assets: raw_id = SAM account (matches node ID for AP-K12-005 entry nodes)
      const im = new Map<string, { display_name: string | null; groups: string[] }>();
      for (const identity of identityItems) {
        const key = baseName(identity.raw_id ?? "");
        if (!key) continue;
        im.set(key, {
          display_name: identity.display_name,
          groups: identity.technology_stack ?? [],
        });
      }
      setNodeIdentities(im);
    }).catch(() => {});
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dateStr]);

  // Fetch real network protocols for snapshot date to label graph edges
  useEffect(() => {
    if (!dateStr) return;
    api.getNetworkEdges({ date_from: dateStr, date_to: dateStr })
      .then((nr) => {
        const pm = new Map<string, string[]>();
        for (const e of nr.edges) {
          const key = `${baseName(e.src_name)}|${baseName(e.tgt_name)}`;
          if (!pm.has(key)) pm.set(key, []);
          const label = e.port && e.port !== "0" ? `${e.protocol}:${e.port}` : e.protocol;
          if (label && !pm.get(key)!.includes(label)) pm.get(key)!.push(label);
        }
        setEdgeProtocols(pm);
      }).catch(() => {});
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dateStr]);

  useEffect(() => {
    function onMouseMove(e: MouseEvent) {
      if (snapIsDraggingLeft.current) {
        const delta = e.clientX - snapDragStartX.current;
        setSnapLeftWidth(Math.max(180, Math.min(500, snapDragStartWidth.current + delta)));
      }
      if (snapIsDraggingRight.current) {
        const delta = snapDragStartX.current - e.clientX;
        setSnapRightWidth(Math.max(200, Math.min(560, snapDragStartWidth.current + delta)));
      }
    }
    function onMouseUp() { snapIsDraggingLeft.current = false; snapIsDraggingRight.current = false; }
    document.addEventListener("mousemove", onMouseMove);
    document.addEventListener("mouseup", onMouseUp);
    return () => {
      document.removeEventListener("mousemove", onMouseMove);
      document.removeEventListener("mouseup", onMouseUp);
    };
  }, []);

  useEffect(() => {
    if (snapSelectedNode || snapSelectedEdge || selectedPath || snapHighlightedPathKeys.size > 0) setSnapRightCollapsed(false);
  }, [snapSelectedNode, snapSelectedEdge, selectedPath, snapHighlightedPathKeys]);

  // Reset narrative when path selection changes
  useEffect(() => {
    const key = selectedPath ? `${selectedPath.pattern_id}|${selectedPath.entry}|${selectedPath.target}` : "";
    if (key !== narrativePathKeyRef.current) {
      narrativePathKeyRef.current = key;
      setRightPaneMode("detail");
      setNarrativeStatus("idle");
      setNarrativeSteps([]);
      setNarrativeBoardBrief("");
      setNarrativeGrantNote("");
      setNarrativeError("");
    }
  }, [selectedPath]);

  function startNarrative() {
    if (!selectedPath) return;
    setRightPaneMode("narrative");
    setNarrativeStatus("loading");
    setNarrativeSteps([]);
    setNarrativeBoardBrief("");
    setNarrativeGrantNote("");
    setNarrativeError("");

    const req: NarrativeStreamRequest = {
      pattern_id: selectedPath.pattern_id,
      entry: selectedPath.entry,
      target: selectedPath.target,
      entry_count: selectedPath.total_entry_count ?? selectedPath.entry_count ?? 1,
      intermediate_nodes: selectedPath.intermediate_nodes ?? [],
      techniques: selectedPath.techniques ?? [],
      entry_assets: selectedPath.entry_assets ?? [],
      internet_facing: false,
    };

    api.streamNarrative(req, {
      onStepHeader: (stepIndex, role, headline) => {
        setNarrativeStatus("streaming");
        setNarrativeSteps((prev) => {
          const next = [...prev];
          next[stepIndex] = { role, headline, body: "" };
          return next;
        });
      },
      onStepChunk: (stepIndex, chunk) => {
        setNarrativeSteps((prev) => {
          const next = [...prev];
          if (next[stepIndex]) {
            next[stepIndex] = { ...next[stepIndex], body: next[stepIndex].body + chunk };
          }
          return next;
        });
      },
      onStepDone: (_stepIndex) => { /* body already accumulated */ },
      onBoardBriefChunk: (chunk) => setNarrativeBoardBrief((b) => b + chunk),
      onGrantNoteChunk: (chunk) => setNarrativeGrantNote((g) => g + chunk),
      onDone: () => setNarrativeStatus("done"),
      onError: (message) => {
        setNarrativeStatus("error");
        setNarrativeError(message);
      },
    }).catch((err) => {
      setNarrativeStatus("error");
      setNarrativeError(String(err));
    });
  }

  function shiftDate(delta: number) {
    const idx = availableDates.indexOf(dateStr);
    if (idx === -1) {
      // not on a known date — find nearest in the requested direction
      const next = delta < 0
        ? [...availableDates].reverse().find((d) => d < dateStr)
        : availableDates.find((d) => d > dateStr);
      if (next) onDateChange(next);
    } else {
      const newIdx = idx + delta;
      if (newIdx >= 0 && newIdx < availableDates.length) onDateChange(availableDates[newIdx]);
    }
  }

  async function handleRecalculate() {
    setRecalculating(true);
    setError("");
    try {
      await api.recalculateSnapshot(dateStr);
      const updated = await api.getDailySnapshot(dateStr);
      setSnapshot(updated);
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : String(e);
      if (msg.includes("422")) {
        setError(`No scan data stored for ${dateStr} — cannot recalculate`);
      } else {
        setError("Recalculate failed.");
      }
    } finally {
      setRecalculating(false);
    }
  }

  const currentIdx = availableDates.indexOf(dateStr);
  const hasPrev = currentIdx > 0 || (currentIdx === -1 && availableDates.some((d) => d < dateStr));
  const hasNext = currentIdx !== -1
    ? currentIdx < availableDates.length - 1
    : availableDates.some((d) => d > dateStr);

  const scConfig: Record<string, { color: string; bg: string; border: string }> = {
    critical: { color: "text-red-700 dark:text-red-400", bg: "bg-red-100 dark:bg-red-600/10", border: "border-red-400 dark:border-red-600/30" },
    high:     { color: "text-orange-700 dark:text-orange-400", bg: "bg-orange-100 dark:bg-orange-600/10", border: "border-orange-400 dark:border-orange-600/30" },
    medium:   { color: "text-yellow-700 dark:text-yellow-400", bg: "bg-yellow-100 dark:bg-yellow-600/10", border: "border-yellow-400 dark:border-yellow-600/30" },
    low:      { color: "text-green-700 dark:text-green-400", bg: "bg-green-100 dark:bg-green-600/10", border: "border-green-400 dark:border-green-600/30" },
  };

  // Highest risk first, so the most urgent paths are easiest to find.
  const sortedAttackPaths = useMemo(
    () => [...(snapshot?.attack_paths ?? [])].sort((a, b) => (b.risk_score ?? -1) - (a.risk_score ?? -1)),
    [snapshot]
  );

  // Paths currently shown in the left pane (mirrors the slice used to render the list)
  const visiblePaths = useMemo(
    () => sortedAttackPaths.slice(0, showAllSnapPaths ? undefined : 10),
    [sortedAttackPaths, showAllSnapPaths]
  );

  // Synthesize graph nodes/edges from VISIBLE paths only — canvas always matches the left pane
  const snapshotGraph = useMemo(() => {
    if (visiblePaths.length === 0) return null;
    const nodeMap = new Map<string, GraphNode>();
    const rank: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };
    for (const path of visiblePaths) {
      const intermediates = path.intermediate_nodes ?? [];
      const allNodes: [string, boolean][] = [
        [path.entry, false],
        ...intermediates.map((n): [string, boolean] => [n, true]),
        [path.target, true],
      ];
      for (const [key, isServer] of allNodes) {
        if (!nodeMap.has(key)) {
          const bn = baseName(key);
          const identity = nodeIdentities.get(bn);
          nodeMap.set(key, {
            id: key, name: key,
            type: identity ? "Identity" : isServer ? "Server" : "Endpoint",
            internet_facing: !isServer && !identity, critical: isServer,
            severity: path.severity, cvss_score: 0,
            cves: nodeVulns.get(bn) ?? [],
            alerts: nodeAlerts.get(bn) ?? [],
            identities: identity ? [{ display_name: identity.display_name, groups: identity.groups }] : [],
          });
        } else {
          const n = nodeMap.get(key)!;
          if ((rank[path.severity] ?? 0) > (rank[n.severity] ?? 0)) n.severity = path.severity;
        }
      }
    }
    const nodes = Array.from(nodeMap.values());
    const edgeSet = new Set<string>();
    const edges: GraphEdge[] = [];
    for (const p of visiblePaths) {
      const chain = [p.entry, ...(p.intermediate_nodes ?? []), p.target];
      for (let i = 0; i < chain.length - 1; i++) {
        const edgeKey = `${chain[i]}→${chain[i + 1]}`;
        if (!edgeSet.has(edgeKey)) {
          edgeSet.add(edgeKey);
          const key = `${baseName(chain[i])}|${baseName(chain[i + 1])}`;
          const protocols = edgeProtocols.get(key) ?? edgeProtocols.get(`${baseName(chain[i + 1])}|${baseName(chain[i])}`) ?? [];
          edges.push({ source: chain[i], target: chain[i + 1], type: "ATTACK_PATH", protocols });
        }
      }
    }
    return { nodes, edges };
  }, [visiblePaths, nodeVulns, nodeAlerts, nodeIdentities, edgeProtocols]);

  return (
    <div className="flex flex-col flex-1 min-h-0 gap-4">
      {/* Date navigation */}
      <div className="flex items-center gap-3 flex-wrap">
        <button
          onClick={() => availableDates.length > 0 && onDateChange(availableDates[0])}
          disabled={!hasPrev}
          title="Earliest date"
          className="p-1.5 rounded-lg border border-gray-300 dark:border-gray-700 text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:border-gray-500 transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
        >
          <ChevronsLeft size={16} />
        </button>
        <button
          onClick={() => shiftDate(-1)}
          disabled={!hasPrev}
          title="Previous date"
          className="p-1.5 rounded-lg border border-gray-300 dark:border-gray-700 text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:border-gray-500 transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
        >
          <ChevronLeft size={16} />
        </button>
        <div className="flex items-center gap-2">
          <Calendar size={15} className="text-gray-500" />
          <input
            type="date"
            value={dateStr}
            max={new Date().toISOString().slice(0, 10)}
            onChange={(e) => onDateChange(e.target.value)}
            className="bg-white dark:bg-gray-800 border border-gray-300 dark:border-gray-700 text-gray-700 dark:text-gray-300 text-sm rounded-lg px-3 py-1.5 focus:outline-none focus:border-blue-600"
          />
        </div>
        <button
          onClick={() => shiftDate(1)}
          disabled={!hasNext}
          title="Next date"
          className="p-1.5 rounded-lg border border-gray-300 dark:border-gray-700 text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:border-gray-500 transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
        >
          <ChevronRight size={16} />
        </button>
        <button
          onClick={() => availableDates.length > 0 && onDateChange(availableDates[availableDates.length - 1])}
          disabled={!hasNext}
          title="Latest date"
          className="p-1.5 rounded-lg border border-gray-300 dark:border-gray-700 text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:border-gray-500 transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
        >
          <ChevronsRight size={16} />
        </button>
        {snapshot && (
          <button
            onClick={handleRecalculate}
            disabled={recalculating}
            title="Recalculate attack paths for this date"
            className="p-1.5 rounded-lg border border-gray-300 dark:border-gray-700 text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:border-gray-500 transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
          >
            {recalculating
              ? <Loader2 size={16} className="animate-spin" />
              : <RefreshCw size={16} />
            }
          </button>
        )}
        {snapshot && (
          <span className="text-gray-500 text-sm">
            {snapshot.attack_path_count} path{snapshot.attack_path_count !== 1 ? "s" : ""}
            {snapshot.new_paths_count > 0 && (
              <span className="text-red-700 dark:text-red-400 ml-2">↑{snapshot.new_paths_count} new</span>
            )}
            {snapshot.resolved_paths_count > 0 && (
              <span className="text-green-700 dark:text-green-400 ml-2">↓{snapshot.resolved_paths_count} resolved</span>
            )}
          </span>
        )}
        {snapshot && (
          <div className="flex items-center gap-2 flex-wrap">
            {[
              { label: "Assets",      value: snapshot.assets_total,          color: "text-blue-700 dark:text-blue-400",   href: `/inventory?date=${dateStr}` },
              { label: "Identities",  value: snapshot.identities_total,      color: "text-purple-700 dark:text-purple-400", href: `/inventory?type=Identity&date=${dateStr}` },
              { label: "Vulns",       value: snapshot.vulnerabilities_total,  color: "text-orange-700 dark:text-orange-400", href: `/vulnerabilities?date=${dateStr}` },
              { label: "Alerts",      value: snapshot.alerts_total,           color: "text-red-700 dark:text-red-400",    href: `/alerts?date=${dateStr}` },
              { label: "Edges",       value: snapshot.edges_total,            color: "text-cyan-700 dark:text-cyan-400",   href: `/network?date=${dateStr}` },
            ].map(({ label, value, color, href }) => (
              <Link
                key={label}
                href={href}
                className="text-xs px-2 py-1 rounded-lg bg-gray-100 dark:bg-gray-800 border border-gray-200 dark:border-gray-700 hover:border-gray-400 dark:hover:border-gray-500 transition-colors"
              >
                <span className={`font-semibold ${color}`}>{value.toLocaleString()}</span>
                <span className="text-gray-500 ml-1">{label}</span>
              </Link>
            ))}
          </div>
        )}
        {snapshot && snapshot.attack_paths.length > 0 && (
          <>
            <div className="flex rounded-lg border border-gray-300 dark:border-gray-700 overflow-hidden text-sm ml-auto">
              {(["list", "graph"] as const).map((v) => (
                <button
                  key={v}
                  onClick={() => setSnapshotView(v)}
                  className={`px-3 py-1.5 capitalize transition-colors ${snapshotView === v ? "bg-blue-600 text-white" : "text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white"}`}
                >
                  {v}
                </button>
              ))}
            </div>
            {snapshotView === "graph" && (
              <select
                value={snapshotLayout}
                onChange={(e) => setSnapshotLayout(e.target.value as LayoutType)}
                className="bg-white dark:bg-gray-800 border border-gray-300 dark:border-gray-700 text-gray-700 dark:text-gray-300 text-sm rounded-lg px-3 py-1.5 focus:outline-none focus:border-blue-600"
              >
                {LAYOUTS.map((l) => (
                  <option key={l.value} value={l.value}>{l.label}</option>
                ))}
              </select>
            )}
          </>
        )}
      </div>

      {loading ? (
        <div className="flex items-center justify-center h-64 text-gray-500 text-sm">Loading snapshot…</div>
      ) : error ? (
        <div className="flex items-center justify-center h-64 text-gray-500 text-sm">{error}</div>
      ) : !snapshot ? null : snapshot.attack_paths.length === 0 ? (
        <div className="flex items-center justify-center h-64 text-gray-500 text-sm">No attack paths recorded for this day.</div>
      ) : snapshotView === "graph" ? (
        <div className="flex flex-1 min-h-0" style={{ minHeight: 400 }}>
          {/* Left panel: path list */}
          {!snapLeftCollapsed && (
            <div className="overflow-y-auto flex-shrink-0 space-y-2" style={{ width: snapLeftWidth }}>
              {visiblePaths
                .map((path, i) => {
                  const sc = scConfig[path.severity] ?? scConfig.low;
                  const pKey = `${path.pattern_id}|${path.entry}|${path.target}`;
                  const isNew = snapshot.new_paths.some((p) => `${p.pattern_id}|${p.entry}|${p.target}` === pKey);
                  const isSelected = selectedPath ? `${selectedPath.pattern_id}|${selectedPath.entry}|${selectedPath.target}` === pKey : false;
                  const hasFilter = snapHighlightedPathKeys.size > 0;
                  const isHighlighted = hasFilter && snapHighlightedPathKeys.has(pKey);
                  return (
                    <button
                      key={i}
                      onClick={() => { setSelectedPath(isSelected ? null : path); setSnapSelectedNode(null); setSnapSelectedEdge(null); setSnapHighlightedPathKeys(new Set()); }}
                      className={`w-full text-left border rounded-xl p-4 transition-all ${
                        isSelected
                          ? "border-blue-500 bg-blue-50 dark:bg-blue-500/15 ring-2 ring-inset ring-blue-500/40 shadow-sm"
                          : isHighlighted
                          ? "border-amber-500/70 bg-amber-500/5 ring-1 ring-amber-500/40"
                          : hasFilter
                          ? "border-gray-200 dark:border-gray-800 opacity-40 pointer-events-none"
                          : "border-gray-200 dark:border-gray-800 hover:border-gray-700"
                      }`}
                      style={isSelected || isHighlighted ? {} : { background: "var(--surface)" }}
                    >
                      <div className="flex items-start justify-between gap-2 mb-2">
                        <div className="flex items-center gap-2">
                          <GitBranch size={13} className="text-gray-500 flex-shrink-0 mt-0.5" />
                          <span className="text-sm font-medium text-gray-900 dark:text-white leading-snug">{path.name || path.id}</span>
                        </div>
                        <div className="flex items-center gap-1.5 flex-shrink-0">
                          {hopBadge(pathHopCount(path))}
                          {isNew && <span className="text-xs px-1.5 py-0.5 rounded bg-red-100 dark:bg-red-600/20 text-red-700 dark:text-red-400 border border-red-400 dark:border-red-600/30">new</span>}
                          {path.risk_score !== undefined && riskBadge(path.risk_score)}
                          <span className={`text-xs px-2 py-0.5 rounded border font-medium ${sc.color} ${sc.bg} ${sc.border}`}>{path.severity}</span>
                        </div>
                      </div>
                      <div className="flex items-center gap-1.5 text-xs text-gray-500 ml-5">
                        <span className="truncate">{path.entry}</span>
                        <ChevronRight size={10} className="flex-shrink-0" />
                        <span className="truncate">{path.target}</span>
                        {path.target_blast_radius !== undefined && blastBadge(path.target_blast_radius)}
                      </div>
                    </button>
                  );
                })}
              {snapshot.attack_paths.length > 10 && (
                <button
                  onClick={() => setShowAllSnapPaths(v => !v)}
                  className="text-xs text-gray-500 hover:text-gray-900 dark:hover:text-white w-full py-2 border-t border-gray-200 dark:border-gray-700 transition-colors"
                >
                  {showAllSnapPaths ? "Show top 10 only ↑" : `Show all ${snapshot.attack_paths.length} paths ↓`}
                </button>
              )}
            </div>
          )}

          {/* Left drag handle + toggle */}
          <div className="relative flex-shrink-0 flex items-stretch" style={{ width: 16 }}>
            <div
              onMouseDown={(e) => {
                if (snapLeftCollapsed) return;
                snapIsDraggingLeft.current = true;
                snapDragStartX.current = e.clientX;
                snapDragStartWidth.current = snapLeftWidth;
                e.preventDefault();
              }}
              className={`w-1 mx-auto rounded-full transition-colors ${snapLeftCollapsed ? "bg-transparent" : "bg-white dark:bg-gray-800 hover:bg-blue-600/60 cursor-col-resize"}`}
            />
            <button
              onClick={() => setSnapLeftCollapsed((c) => !c)}
              className="absolute top-3 left-1/2 -translate-x-1/2 w-5 h-5 rounded-full bg-white dark:bg-gray-800 border border-gray-300 dark:border-gray-700 flex items-center justify-center text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:border-gray-500 transition-colors z-10"
              title={snapLeftCollapsed ? "Expand panel" : "Collapse panel"}
            >
              {snapLeftCollapsed ? <PanelLeftOpen size={11} /> : <PanelLeftClose size={11} />}
            </button>
          </div>

          {/* Graph canvas — full height */}
          <div className="flex-1 min-h-0 rounded-xl overflow-hidden border border-gray-200 dark:border-gray-800">
            {snapshotGraph && (
              <AttackGraph
                nodes={snapshotGraph.nodes}
                edges={snapshotGraph.edges}
                highlightNodeIds={selectedPath ? [selectedPath.entry, ...(selectedPath.intermediate_nodes ?? []), selectedPath.target] : []}
                highlightEdges={selectedPath ? (() => {
                  const chain = [selectedPath.entry, ...(selectedPath.intermediate_nodes ?? []), selectedPath.target];
                  return chain.slice(0, -1).map((n, i) => ({ source: n, target: chain[i + 1] }));
                })() : []}
                entryNodeId={selectedPath?.entry}
                entryAssets={selectedPath?.entry_assets}
                entryCount={selectedPath?.total_entry_count}
                pathTechniques={selectedPath?.techniques}
                onNodeClick={(node) => {
                  setSnapSelectedNode(node as GraphNode);
                  setSnapSelectedEdge(null);
                  setSelectedPath(null);
                  if (snapshot) {
                    const keys = new Set(snapshot.attack_paths
                      .filter(p => p.entry === node.id || p.target === node.id || (p.intermediate_nodes ?? []).includes(node.id))
                      .map(p => `${p.pattern_id}|${p.entry}|${p.target}`));
                    setSnapHighlightedPathKeys(keys);
                  }
                }}
                onEdgeClick={(edge) => {
                  setSnapSelectedNode(null);
                  setSnapSelectedEdge(edge as GraphEdge);
                  // If a path is selected, keep it so techniques remain visible in edge detail
                  if (!selectedPath) {
                    if (snapshot) {
                      const keys = new Set(snapshot.attack_paths
                        .filter(p => {
                          const chain = [p.entry, ...(p.intermediate_nodes ?? []), p.target];
                          for (let i = 0; i < chain.length - 1; i++) {
                            if (chain[i] === edge.source && chain[i + 1] === edge.target) return true;
                          }
                          return false;
                        })
                        .map(p => `${p.pattern_id}|${p.entry}|${p.target}`));
                      setSnapHighlightedPathKeys(keys);
                    }
                  }
                }}
                onPaneClick={() => {
                  setSnapSelectedNode(null);
                  setSnapSelectedEdge(null);
                  setSelectedPath(null);
                  setSnapHighlightedPathKeys(new Set());
                }}
                layout={snapshotLayout}
                colorMode={colorMode}
              />
            )}
          </div>

          {/* Right drag handle + toggle */}
          <div className="relative flex-shrink-0 flex items-stretch" style={{ width: 16 }}>
            <div
              onMouseDown={(e) => {
                if (snapRightCollapsed) return;
                snapIsDraggingRight.current = true;
                snapDragStartX.current = e.clientX;
                snapDragStartWidth.current = snapRightWidth;
                e.preventDefault();
              }}
              className={`w-1 mx-auto rounded-full transition-colors ${snapRightCollapsed ? "bg-transparent" : "bg-white dark:bg-gray-800 hover:bg-blue-600/60 cursor-col-resize"}`}
            />
            <button
              onClick={() => setSnapRightCollapsed((c) => !c)}
              className="absolute top-3 left-1/2 -translate-x-1/2 w-5 h-5 rounded-full bg-white dark:bg-gray-800 border border-gray-300 dark:border-gray-700 flex items-center justify-center text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:border-gray-500 transition-colors z-10"
              title={snapRightCollapsed ? "Expand details panel" : "Collapse details panel"}
            >
              {snapRightCollapsed ? <ChevronLeft size={11} /> : <ChevronRight size={11} />}
            </button>
          </div>

          {/* Right detail panel */}
          {!snapRightCollapsed && (
            <div className="flex-shrink-0 rounded-xl border border-gray-200 dark:border-gray-800 overflow-hidden" style={{ width: snapRightWidth, background: "var(--surface)" }}>
              {snapSelectedNode ? (
                <NodeDetailPanel node={snapSelectedNode} graphData={null} onClose={() => setSnapSelectedNode(null)} severityConfig={scConfig} />
              ) : snapSelectedEdge ? (
                <EdgeDetailPanel
                  edge={{
                    ...snapSelectedEdge,
                    protocols: (() => {
                      const key = `${baseName(snapSelectedEdge.source)}|${baseName(snapSelectedEdge.target)}`;
                      return edgeProtocols.get(key) ?? edgeProtocols.get(`${baseName(snapSelectedEdge.target)}|${baseName(snapSelectedEdge.source)}`) ?? snapSelectedEdge.protocols ?? [];
                    })(),
                  }}
                  graphData={null}
                  onClose={() => setSnapSelectedEdge(null)}
                  severityConfig={scConfig}
                />
              ) : selectedPath && rightPaneMode === "detail" ? (
                <div className="p-5 overflow-y-auto h-full">
                  {/* Header */}
                  <div className="flex items-start justify-between mb-4">
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2 mb-1 flex-wrap">
                        <span className={`text-xs px-1.5 py-0.5 rounded border font-medium ${(scConfig[selectedPath.severity] ?? scConfig.low).color} ${(scConfig[selectedPath.severity] ?? scConfig.low).bg} ${(scConfig[selectedPath.severity] ?? scConfig.low).border}`}>{selectedPath.severity}</span>
                        {snapshot.new_paths.some((p) => `${p.pattern_id}|${p.entry}|${p.target}` === `${selectedPath.pattern_id}|${selectedPath.entry}|${selectedPath.target}`) && (
                          <span className="text-xs px-1.5 py-0.5 rounded bg-red-100 dark:bg-red-600/20 text-red-700 dark:text-red-400 border border-red-400 dark:border-red-600/30">new</span>
                        )}
                      </div>
                      <div className="text-sm font-semibold text-gray-900 dark:text-white leading-snug">{selectedPath.name || selectedPath.pattern_id}</div>
                      <div className="text-xs text-gray-400 dark:text-gray-500 font-mono mt-0.5">{selectedPath.pattern_id}</div>
                    </div>
                    <button onClick={() => setSelectedPath(null)} className="text-gray-500 hover:text-gray-700 dark:hover:text-gray-300 text-xl leading-none ml-3 flex-shrink-0">×</button>
                  </div>

                  {/* Attack Chain — step-by-step */}
                  {(() => {
                    const chain = [selectedPath.entry, ...(selectedPath.intermediate_nodes ?? []), selectedPath.target];
                    return (
                      <div className="mb-5">
                        <div className="text-xs text-gray-500 uppercase font-medium tracking-wide mb-3">
                          Attack Chain · {chain.length} step{chain.length !== 1 ? "s" : ""}
                        </div>
                        {chain.map((nodeKey, i) => {
                          const bn = baseName(nodeKey);
                          const isFirst = i === 0;
                          const isLast = i === chain.length - 1;
                          const nextKey = chain[i + 1];
                          const node = snapshotGraph?.nodes.find((n) => n.id === nodeKey);
                          const cves = nodeVulns.get(bn) ?? [];
                          const alerts = nodeAlerts.get(bn) ?? [];
                          const identity = nodeIdentities.get(bn);
                          const nodeType = node?.type ?? (identity ? "Identity" : (!isFirst || (selectedPath.intermediate_nodes ?? []).length > 0) && !isFirst ? "Server" : "Endpoint");
                          const edgeKey = nextKey ? `${bn}|${baseName(nextKey)}` : "";
                          const protos = nextKey ? (edgeProtocols.get(edgeKey) ?? edgeProtocols.get(`${baseName(nextKey)}|${bn}`) ?? []) : [];
                          const stepLabel = isFirst ? "Entry" : isLast ? "Target" : "Pivot";
                          const stepChipCls = isFirst
                            ? "bg-blue-50 dark:bg-blue-900/20 border-blue-200 dark:border-blue-700/40 text-blue-700 dark:text-blue-400"
                            : isLast
                            ? "bg-red-50 dark:bg-red-900/20 border-red-200 dark:border-red-600/40 text-red-700 dark:text-red-400"
                            : "bg-amber-50 dark:bg-amber-900/20 border-amber-200 dark:border-amber-600/40 text-amber-700 dark:text-amber-400";

                          return (
                            <div key={`${nodeKey}-${i}`} className="flex gap-2.5">
                              {/* Timeline spine */}
                              <div className="flex flex-col items-center flex-shrink-0 w-6">
                                <div className={`w-6 h-6 rounded-full flex items-center justify-center text-xs font-bold border ${
                                  isFirst ? "bg-blue-100 dark:bg-blue-900/30 border-blue-300 dark:border-blue-600/50 text-blue-700 dark:text-blue-400"
                                  : isLast ? "bg-red-100 dark:bg-red-900/30 border-red-300 dark:border-red-600/50 text-red-700 dark:text-red-400"
                                  : "bg-amber-100 dark:bg-amber-900/30 border-amber-300 dark:border-amber-600/50 text-amber-700 dark:text-amber-400"
                                }`}>
                                  {i + 1}
                                </div>
                                {!isLast && <div className="w-px flex-1 min-h-[2rem] bg-gray-200 dark:bg-gray-700 mt-1" />}
                              </div>

                              {/* Node card */}
                              <div className="flex-1 min-w-0 pb-4">
                                {/* Chips row */}
                                <div className="flex items-center gap-1 flex-wrap mb-1">
                                  <span className={`text-xs px-1 py-0.5 rounded border font-medium ${stepChipCls}`}>{stepLabel}</span>
                                  <span className="text-xs px-1 py-0.5 rounded border bg-gray-50 dark:bg-gray-800 border-gray-200 dark:border-gray-700 text-gray-500 dark:text-gray-400">{nodeType}</span>
                                  {node?.critical && <span className="text-xs px-1 py-0.5 rounded border bg-orange-50 dark:bg-orange-900/20 border-orange-200 dark:border-orange-600/30 text-orange-700 dark:text-orange-400">critical</span>}
                                  {node?.internet_facing && <span className="text-xs px-1 py-0.5 rounded border bg-purple-50 dark:bg-purple-900/20 border-purple-200 dark:border-purple-600/30 text-purple-700 dark:text-purple-400">internet-facing</span>}
                                </div>

                                {/* Node name */}
                                <div className="font-mono text-xs text-gray-900 dark:text-gray-100 break-all leading-relaxed">{nodeKey}</div>

                                {/* Identity details */}
                                {identity && (
                                  <div className="mt-1 text-xs text-gray-500 dark:text-gray-400">
                                    {identity.display_name && <span className="text-gray-700 dark:text-gray-300 font-medium">{identity.display_name}</span>}
                                    {identity.groups.length > 0 && (
                                      <span className="ml-1">· {identity.groups.slice(0, 2).join(", ")}{identity.groups.length > 2 ? ` +${identity.groups.length - 2}` : ""}</span>
                                    )}
                                  </div>
                                )}

                                {/* Compact counts — full details available on canvas node hover */}
                                {(cves.length > 0 || alerts.length > 0) && (
                                  <div className="mt-1.5 flex items-center gap-3 text-xs">
                                    {alerts.length > 0 && (
                                      <span className="text-red-600 dark:text-red-400 font-medium">Alerts: {alerts.length}</span>
                                    )}
                                    {cves.length > 0 && (
                                      <span className="text-orange-600 dark:text-orange-400 font-medium">Vulns: {cves.length}</span>
                                    )}
                                  </div>
                                )}

                                {/* Edge → next hop protocols */}
                                {!isLast && (
                                  <div className="mt-2 flex items-center gap-1.5 text-xs">
                                    <span className="text-gray-300 dark:text-gray-600">↓</span>
                                    {protos.length > 0 ? protos.map((p) => (
                                      <span key={p} className="font-mono bg-white dark:bg-gray-800 border border-gray-200 dark:border-gray-700 text-gray-600 dark:text-gray-400 px-1.5 py-0.5 rounded">{p}</span>
                                    )) : (
                                      <span className="text-gray-400 dark:text-gray-600 italic text-xs">lateral movement</span>
                                    )}
                                  </div>
                                )}
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    );
                  })()}

                  <RecommendationsPanel recommendations={selectedPath.recommendations} />

                  {/* ✦ Explain This Path button */}
                  <div className="mt-5 pt-5 border-t border-gray-200 dark:border-gray-700">
                    <button
                      onClick={startNarrative}
                      title="Generate a step-by-step plain-English breakdown of how this attack works and who is at risk."
                      className="w-full flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg border border-violet-300 dark:border-violet-700/60 bg-violet-50 dark:bg-violet-900/10 text-violet-700 dark:text-violet-400 hover:bg-violet-100 dark:hover:bg-violet-900/20 hover:border-violet-400 dark:hover:border-violet-600 transition-colors text-sm font-medium"
                    >
                      <span>✦</span>
                      <span>Explain This Path</span>
                    </button>
                  </div>
                </div>
              ) : selectedPath && rightPaneMode === "narrative" ? (
                /* ── Narrative streaming view ── */
                <div className="p-5 overflow-y-auto h-full">
                  {/* Header */}
                  <div className="flex items-center justify-between mb-5">
                    <button
                      onClick={() => setRightPaneMode("detail")}
                      className="flex items-center gap-1.5 text-xs text-gray-500 hover:text-gray-900 dark:hover:text-white transition-colors"
                    >
                      <ChevronLeft size={13} />
                      Back to Details
                    </button>
                    <span className="text-xs text-violet-600 dark:text-violet-400 font-medium flex items-center gap-1">
                      <span>✦</span> AI Explanation
                    </span>
                  </div>

                  {/* Loading skeleton */}
                  {narrativeStatus === "loading" && (
                    <div className="space-y-3">
                      <div className="h-4 bg-gray-200 dark:bg-gray-700 rounded animate-pulse w-3/4" />
                      <div className="h-3 bg-gray-100 dark:bg-gray-800 rounded animate-pulse w-full" />
                      <div className="h-3 bg-gray-100 dark:bg-gray-800 rounded animate-pulse w-5/6" />
                    </div>
                  )}

                  {/* Error */}
                  {narrativeStatus === "error" && (
                    <div className="rounded-lg border border-red-200 dark:border-red-800/50 bg-red-50 dark:bg-red-900/10 p-4">
                      <div className="text-sm font-medium text-red-700 dark:text-red-400 mb-1">Generation failed</div>
                      <div className="text-xs text-red-600 dark:text-red-300">{narrativeError || "Unknown error"}</div>
                      <button
                        onClick={startNarrative}
                        className="mt-3 text-xs text-red-600 dark:text-red-400 hover:underline"
                      >
                        Try again
                      </button>
                    </div>
                  )}

                  {/* Steps */}
                  {narrativeSteps.map((step, i) => {
                    const roleColor =
                      step.role === "entry"  ? "text-blue-700 dark:text-blue-400 border-blue-200 dark:border-blue-700/40" :
                      step.role === "target" ? "text-red-700 dark:text-red-400 border-red-200 dark:border-red-600/40" :
                                               "text-amber-700 dark:text-amber-400 border-amber-200 dark:border-amber-600/40";
                    const circleColor =
                      step.role === "entry"  ? "bg-blue-100 dark:bg-blue-900/30 border-blue-300 dark:border-blue-600/50 text-blue-700 dark:text-blue-400" :
                      step.role === "target" ? "bg-red-100 dark:bg-red-900/30 border-red-300 dark:border-red-600/50 text-red-700 dark:text-red-400" :
                                               "bg-amber-100 dark:bg-amber-900/30 border-amber-300 dark:border-amber-600/50 text-amber-700 dark:text-amber-400";
                    const isLast = i === narrativeSteps.length - 1;
                    const isStreaming = narrativeStatus === "streaming" && isLast && !step.body.length;
                    return (
                      <div key={i} className="flex gap-2.5 mb-1">
                        <div className="flex flex-col items-center flex-shrink-0 w-6">
                          <div className={`w-6 h-6 rounded-full flex items-center justify-center text-xs font-bold border flex-shrink-0 ${circleColor}`}>
                            {i + 1}
                          </div>
                          {!isLast && <div className="w-px flex-1 min-h-[1.5rem] bg-gray-200 dark:bg-gray-700 mt-1" />}
                        </div>
                        <div className="flex-1 min-w-0 pb-4">
                          <div className={`text-xs font-semibold mb-1 border-b pb-1 ${roleColor}`}>
                            {step.headline || <span className="opacity-50">…</span>}
                          </div>
                          {isStreaming ? (
                            <div className="space-y-1.5">
                              <div className="h-3 bg-gray-100 dark:bg-gray-800 rounded animate-pulse w-full" />
                              <div className="h-3 bg-gray-100 dark:bg-gray-800 rounded animate-pulse w-4/5" />
                            </div>
                          ) : (
                            <p className="text-xs text-gray-600 dark:text-gray-300 leading-relaxed">
                              {step.body}
                              {narrativeStatus === "streaming" && isLast && step.body && (
                                <span className="animate-pulse ml-0.5">▌</span>
                              )}
                            </p>
                          )}
                        </div>
                      </div>
                    );
                  })}

                  {/* Board Brief */}
                  {narrativeBoardBrief && (
                    <div className="mt-4 rounded-lg border border-violet-200 dark:border-violet-700/40 bg-violet-50 dark:bg-violet-900/10 p-4">
                      <div className="text-xs font-semibold text-violet-700 dark:text-violet-400 uppercase tracking-wide mb-2">
                        What to Tell the Board
                      </div>
                      <p className="text-xs text-gray-700 dark:text-gray-200 leading-relaxed">
                        {narrativeBoardBrief}
                        {narrativeStatus === "streaming" && !narrativeGrantNote && (
                          <span className="animate-pulse ml-0.5">▌</span>
                        )}
                      </p>
                    </div>
                  )}

                  {/* Grant Note */}
                  {narrativeGrantNote && (
                    <div className="mt-3 flex items-start gap-2 rounded-lg border border-blue-200 dark:border-blue-700/40 bg-blue-50 dark:bg-blue-900/10 p-3">
                      <span className="text-blue-600 dark:text-blue-400 text-sm flex-shrink-0">💰</span>
                      <p className="text-xs text-blue-700 dark:text-blue-300 leading-relaxed">
                        {narrativeGrantNote}
                        {narrativeStatus === "streaming" && (
                          <span className="animate-pulse ml-0.5">▌</span>
                        )}
                      </p>
                    </div>
                  )}

                  {/* Regenerate button once done */}
                  {narrativeStatus === "done" && (
                    <button
                      onClick={startNarrative}
                      className="mt-4 text-xs text-gray-400 hover:text-gray-700 dark:hover:text-gray-200 transition-colors flex items-center gap-1"
                    >
                      <RefreshCw size={11} />
                      Regenerate
                    </button>
                  )}
                </div>
              ) : snapHighlightedPathKeys.size > 0 ? (
                <div className="flex flex-col items-center justify-center h-full text-center p-8">
                  <div className="w-10 h-10 rounded-full bg-amber-100 dark:bg-amber-900/30 flex items-center justify-center mb-3">
                    <GitBranch size={16} className="text-amber-600 dark:text-amber-400" />
                  </div>
                  <p className="text-gray-900 dark:text-white text-sm font-medium">{snapHighlightedPathKeys.size} path{snapHighlightedPathKeys.size !== 1 ? "s" : ""} highlighted</p>
                  <p className="text-gray-500 dark:text-gray-400 text-xs mt-1">Click a highlighted path in the left panel to see its details</p>
                </div>
              ) : (
                <div className="flex flex-col items-center justify-center h-full text-center p-8">
                  <div className="w-10 h-10 rounded-full bg-gray-100 dark:bg-gray-800 flex items-center justify-center mb-3">
                    <Filter size={16} className="text-gray-400" />
                  </div>
                  <p className="text-gray-500 dark:text-gray-400 text-sm">Click a path, node, or edge</p>
                  <p className="text-gray-500 dark:text-gray-600 text-xs mt-1">to see details here</p>
                </div>
              )}
            </div>
          )}
        </div>
      ) : (
        <div className="flex gap-4 min-h-0">
          {/* Path list */}
          <div className="w-80 flex-shrink-0 space-y-2 overflow-y-auto" style={{ maxHeight: "calc(100vh - 280px)" }}>
            {visiblePaths
              .map((path, i) => {
                const sc = scConfig[path.severity] ?? scConfig.low;
                const isNew = snapshot.new_paths.some((p) => p.id === path.id);
                return (
                  <button
                    key={i}
                    onClick={() => setSelectedPath(selectedPath?.id === path.id ? null : path)}
                    className={`w-full text-left border rounded-xl p-4 transition-colors ${
                      selectedPath?.id === path.id
                        ? "border-blue-500 bg-blue-50 dark:bg-blue-500/15 ring-2 ring-inset ring-blue-500/40 shadow-sm"
                        : "border-gray-200 dark:border-gray-800 hover:border-gray-700"
                    }`}
                    style={selectedPath?.id === path.id ? {} : { background: "var(--surface)" }}
                  >
                    <div className="flex items-start justify-between gap-2 mb-2">
                      <div className="flex items-center gap-2">
                        <GitBranch size={13} className="text-gray-500 flex-shrink-0 mt-0.5" />
                        <span className="text-sm font-medium text-gray-900 dark:text-white leading-snug">{path.name || path.id}</span>
                      </div>
                      <div className="flex items-center gap-1.5 flex-shrink-0">
                        {hopBadge(pathHopCount(path))}
                        {isNew && <span className="text-xs px-1.5 py-0.5 rounded bg-red-600/20 text-red-400 border border-red-600/30">new</span>}
                        {path.risk_score !== undefined && riskBadge(path.risk_score)}
                        <span className={`text-xs px-2 py-0.5 rounded border font-medium ${sc.color} ${sc.bg} ${sc.border}`}>{path.severity}</span>
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5 text-xs text-gray-500 ml-5">
                      <span className="truncate">{path.entry}</span>
                      <ChevronRight size={10} className="flex-shrink-0" />
                      <span className="truncate">{path.target}</span>
                      {path.target_blast_radius !== undefined && blastBadge(path.target_blast_radius)}
                    </div>
                  </button>
                );
              })}
            {snapshot.attack_paths.length > 10 && (
              <button
                onClick={() => setShowAllSnapPaths(v => !v)}
                className="text-xs text-gray-500 hover:text-gray-900 dark:hover:text-white w-full py-2 border-t border-gray-200 dark:border-gray-700 transition-colors"
              >
                {showAllSnapPaths ? "Show top 10 only ↑" : `Show all ${snapshot.attack_paths.length} paths ↓`}
              </button>
            )}
          </div>

          {/* Detail panel */}
          {selectedPath ? (
            <div className="flex-1 border border-gray-200 dark:border-gray-800 rounded-xl p-6 overflow-y-auto" style={{ background: "var(--surface)", maxHeight: "calc(100vh - 280px)" }}>
              <div className="flex items-center justify-between mb-5">
                <div>
                  <h2 className="font-semibold text-gray-900 dark:text-white">{selectedPath.name || selectedPath.id}</h2>
                  <p className="text-xs text-gray-500 mt-1 font-mono">{selectedPath.pattern_id}</p>
                </div>
                <span className={`text-xs px-2 py-1 rounded border font-medium ${(scConfig[selectedPath.severity] ?? scConfig.low).color} ${(scConfig[selectedPath.severity] ?? scConfig.low).bg} ${(scConfig[selectedPath.severity] ?? scConfig.low).border}`}>
                  {selectedPath.severity}
                </span>
              </div>
              <div className="grid grid-cols-2 gap-4 mb-6">
                <div>
                  <div className="text-xs text-gray-500 uppercase mb-1">Entry</div>
                  <div className="text-sm text-gray-900 dark:text-white font-mono">{selectedPath.entry}</div>
                </div>
                <div>
                  <div className="text-xs text-gray-500 uppercase mb-1">Target</div>
                  <div className="text-sm text-gray-900 dark:text-white font-mono">{selectedPath.target}</div>
                </div>
              </div>
              {selectedPath.techniques.length > 0 && (
                <div>
                  <div className="text-xs text-gray-500 uppercase mb-3">MITRE ATT&CK</div>
                  <div className="space-y-1.5">
                    {selectedPath.techniques.map((t, i) => {
                      const info = getMitreTechnique(t);
                      const url = `https://attack.mitre.org/techniques/${t.replace(".", "/")}`;
                      return (
                        <a key={i} href={url} target="_blank" rel="noreferrer"
                          className="flex items-center gap-2 px-2 py-1.5 rounded-lg hover:bg-gray-100 dark:hover:bg-gray-800 transition-colors group">
                          <AlertTriangle size={12} className="text-yellow-500 flex-shrink-0" />
                          <span className="font-mono text-xs font-bold text-blue-600 dark:text-blue-400 flex-shrink-0 group-hover:underline">{t}</span>
                          <span className="text-xs text-gray-600 dark:text-gray-400 truncate">{info ? `— ${info.name}` : "↗"}</span>
                        </a>
                      );
                    })}
                  </div>
                </div>
              )}
              <RecommendationsPanel recommendations={selectedPath.recommendations} />
            </div>
          ) : (
            <div className="flex-1 border border-gray-200 dark:border-gray-800 rounded-xl flex items-center justify-center text-center p-12" style={{ background: "var(--surface)" }}>
              <div>
                <GitBranch size={32} className="text-gray-700 mx-auto mb-4" />
                <p className="text-gray-500 text-sm">Select a path to see details</p>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function AttackPathsInner() {
  const searchParams = useSearchParams();
  const queryScanId = searchParams.get("scan");
  const queryPathIndex = searchParams.get("path");
  const queryDate = searchParams.get("date");
  const { theme } = useTheme();
  const colorMode = theme === "dark" ? "dark" : "light";

  const todayStr = new Date().toISOString().slice(0, 10);
  const [mode, setMode] = useState<"snapshot" | "scan">("snapshot");
  const [snapshotDate, setSnapshotDate] = useState(queryDate ?? todayStr);

  const [scans, setScans] = useState<Scan[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string>("");
  const [graphData, setGraphData] = useState<GraphData | null>(null);
  const [selectedPath, setSelectedPath] = useState<AttackPath | null>(null);
  const [filter, setFilter] = useState("all");
  const [loadingScans, setLoadingScans] = useState(true);
  const [loadingGraph, setLoadingGraph] = useState(false);
  const [graphError, setGraphError] = useState("");
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<GraphEdge | null>(null);
  const [scanHighlightedPaths, setScanHighlightedPaths] = useState<AttackPath[]>([]);
  const [view, setView] = useState<"graph" | "list">("graph");
  const [layout, setLayout] = useState<LayoutType>("horizontal");
  const [panelCollapsed, setPanelCollapsed] = useState(false);
  const [rightPanelCollapsed, setRightPanelCollapsed] = useState(false);
  const [leftWidth, setLeftWidth] = useState(360);
  const [rightWidth, setRightWidth] = useState(300);
  const didAutoSelect = useRef(false);
  const isDragging = useRef(false);
  const isRightDragging = useRef(false);
  const dragStartX = useRef(0);
  const dragStartWidth = useRef(0);

  useEffect(() => {
    function onMouseMove(e: MouseEvent) {
      if (isDragging.current) {
        const delta = e.clientX - dragStartX.current;
        setLeftWidth(Math.max(180, Math.min(560, dragStartWidth.current + delta)));
      }
      if (isRightDragging.current) {
        // dragging left = wider right panel
        const delta = dragStartX.current - e.clientX;
        setRightWidth(Math.max(200, Math.min(600, dragStartWidth.current + delta)));
      }
    }
    function onMouseUp() { isDragging.current = false; isRightDragging.current = false; }
    document.addEventListener("mousemove", onMouseMove);
    document.addEventListener("mouseup", onMouseUp);
    return () => {
      document.removeEventListener("mousemove", onMouseMove);
      document.removeEventListener("mouseup", onMouseUp);
    };
  }, []);

  // Load completed scans for selector
  useEffect(() => {
    api.getScans()
      .then((s) => {
        const completed = s.filter((x) => x.status === "completed");
        setScans(completed);
        if (queryScanId && completed.find((x) => x.id === queryScanId)) {
          setSelectedScanId(queryScanId);
        } else if (completed.length > 0) {
          setSelectedScanId(completed[0].id);
        }
      })
      .catch(() => {})
      .finally(() => setLoadingScans(false));
  }, [queryScanId]);

  // Load graph data when scan selected
  useEffect(() => {
    if (!selectedScanId) return;
    setLoadingGraph(true);
    setGraphData(null);
    setSelectedPath(null);
    setGraphError("");
    didAutoSelect.current = false;
    api.getAttackPaths(selectedScanId)
      .then((data) => setGraphData(data as GraphData))
      .catch(() => setGraphError("No graph data available for this scan yet."))
      .finally(() => setLoadingGraph(false));
  }, [selectedScanId]);

  // Auto-select path from query param once graph data is loaded
  useEffect(() => {
    if (!graphData || didAutoSelect.current) return;
    if (queryPathIndex !== null && selectedScanId === queryScanId) {
      const idx = parseInt(queryPathIndex, 10);
      if (!isNaN(idx) && graphData.paths[idx]) {
        setSelectedPath(graphData.paths[idx]);
        didAutoSelect.current = true;
      }
    }
  }, [graphData, queryPathIndex, queryScanId, selectedScanId]);

  const filtered = graphData?.paths.filter(
    (p) => filter === "all" || p.severity === filter
  ) ?? [];

  const handleNodeClick = useCallback((node: GraphNode) => {
    if (!graphData) return;
    const matching = graphData.paths.filter((p) => p.node_ids.includes(node.id));
    setScanHighlightedPaths(matching);
    setSelectedPath(null);
    setSelectedNode(node);
    setSelectedEdge(null);
  }, [graphData]);

  const handleEdgeClick = useCallback((edge: GraphEdge) => {
    if (!graphData) return;
    const matching = graphData.paths.filter((p) => {
      const ids = p.node_ids;
      for (let i = 0; i < ids.length - 1; i++) {
        if (ids[i] === edge.source && ids[i + 1] === edge.target) return true;
      }
      return false;
    });
    setScanHighlightedPaths(matching);
    setSelectedPath(null);
    setSelectedNode(null);
    setSelectedEdge(edge);
  }, [graphData]);

  const handlePaneClick = useCallback(() => {
    setScanHighlightedPaths([]);
    setSelectedEdge(null);
    setSelectedNode(null);
    setSelectedPath(null);
  }, []);

  // Auto-expand right detail panel when a node or edge is selected
  useEffect(() => {
    if (selectedNode || selectedEdge || selectedPath || scanHighlightedPaths.length > 0) setRightPanelCollapsed(false);
  }, [selectedNode, selectedEdge, selectedPath, scanHighlightedPaths]);

  const displayedNodes = graphData?.nodes ?? [];
  const displayedEdges = graphData?.edges ?? [];
  const panelPaths = filtered;

  const highlightIds = selectedPath
    ? selectedPath.node_ids
    : scanHighlightedPaths.length > 0
    ? [...new Set(scanHighlightedPaths.flatMap((p) => p.node_ids))]
    : [];

  const highlightEdges = selectedPath
    ? selectedPath.node_ids.slice(0, -1).map((id, i) => ({ source: id, target: selectedPath.node_ids[i + 1] }))
    : scanHighlightedPaths.length > 0
    ? [...new Set(scanHighlightedPaths.flatMap((p) =>
        p.node_ids.slice(0, -1).map((id, i) => `${id}|${p.node_ids[i + 1]}`)
      ))].map((k) => { const [s, t] = k.split("|"); return { source: s, target: t }; })
    : [];

  return (
    <div className="flex flex-col h-full gap-6">
      {/* Header */}
      <div>
      <div className="flex items-center justify-between mb-4">
        <div>
          <h1 className="text-2xl font-bold text-gray-900 dark:text-white mb-1">Attack Paths</h1>
          <p className="text-gray-500 dark:text-gray-400 text-sm">Graph-based attack path analysis across your cloud infrastructure.</p>
        </div>
        <div className="flex items-center gap-3">
          {/* Mode toggle */}
          <div className="flex rounded-lg border border-gray-300 dark:border-gray-700 overflow-hidden text-sm">
            {(["snapshot", "scan"] as const).map((m) => (
              <button
                key={m}
                onClick={() => setMode(m)}
                className={`px-3 py-1.5 transition-colors ${
                  mode === m ? "bg-blue-600 text-white" : "text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white"
                }`}
              >
                {m === "snapshot" ? "Daily Snapshot" : "Scan Graph"}
              </button>
            ))}
          </div>
          {/* Scan selector (scan mode only) */}
          {mode === "scan" && <select
            value={selectedScanId}
            onChange={(e) => setSelectedScanId(e.target.value)}
            className="bg-white dark:bg-gray-800 border border-gray-300 dark:border-gray-700 text-gray-700 dark:text-gray-300 text-sm rounded-lg px-3 py-1.5 focus:outline-none focus:border-blue-600"
          >
            {loadingScans ? (
              <option>Loading scans...</option>
            ) : scans.length === 0 ? (
              <option>No completed scans</option>
            ) : (
              scans.map((s) => (
                <option key={s.id} value={s.id}>{s.name} ({s.provider})</option>
              ))
            )}
          </select>}
          {/* View toggle (scan mode only) */}
          {mode === "scan" && <div className="flex rounded-lg border border-gray-300 dark:border-gray-700 overflow-hidden text-sm">
            {(["list", "graph"] as const).map((v) => (
              <button
                key={v}
                onClick={() => setView(v)}
                className={`px-3 py-1.5 capitalize transition-colors ${
                  view === v ? "bg-blue-600 text-white" : "text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white"
                }`}
              >
                {v}
              </button>
            ))}
          </div>}
          {/* Layout selector (graph view only) */}
          {mode === "scan" && view === "graph" && (
            <select
              value={layout}
              onChange={(e) => setLayout(e.target.value as LayoutType)}
              className="bg-white dark:bg-gray-800 border border-gray-300 dark:border-gray-700 text-gray-700 dark:text-gray-300 text-sm rounded-lg px-3 py-1.5 focus:outline-none focus:border-blue-600"
            >
              {LAYOUTS.map((l) => (
                <option key={l.value} value={l.value}>{l.label}</option>
              ))}
            </select>
          )}
          {/* Severity filter (scan mode only) */}
          {mode === "scan" && <div className="flex items-center gap-2">
            <Filter size={14} className="text-gray-500" />
            <select
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              className="bg-white dark:bg-gray-800 border border-gray-300 dark:border-gray-700 text-gray-700 dark:text-gray-300 text-sm rounded-lg px-3 py-1.5 focus:outline-none focus:border-blue-600"
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
            </select>
          </div>}
        </div>
      </div>
      <DatePageNav date={mode === "snapshot" ? snapshotDate : ""} />
      </div>

      {/* Snapshot mode */}
      {mode === "snapshot" && (
        <div className="flex flex-col flex-1 min-h-0">
          <SnapshotView dateStr={snapshotDate} onDateChange={setSnapshotDate} />
        </div>
      )}

      {/* Scan Graph mode: Content */}
      {mode === "scan" && (loadingGraph ? (
        <div className="flex items-center justify-center h-64 text-gray-500 text-sm">Loading graph data...</div>
      ) : graphError ? (
        <div className="flex items-center justify-center h-64 text-gray-500 text-sm">{graphError}</div>
      ) : !graphData ? null : (
        <div className="flex flex-1 min-h-0" style={{ minHeight: 0 }}>
          {/* Path list */}
          {!panelCollapsed && (
            <div className="overflow-y-auto flex-shrink-0" style={{ width: leftWidth }}>
            {scanHighlightedPaths.length > 0 && (
              <div className="flex items-center justify-between gap-2 mb-2 px-1 py-1.5 rounded-lg bg-amber-100 dark:bg-amber-900/20 border border-amber-400 dark:border-amber-600/40 text-xs text-amber-700 dark:text-amber-400">
                <span>{scanHighlightedPaths.length} matching path{scanHighlightedPaths.length !== 1 ? "s" : ""} — click to view</span>
                <button onClick={() => setScanHighlightedPaths([])} className="hover:text-gray-900 dark:hover:text-white transition-colors">✕</button>
              </div>
            )}
            <div className="space-y-2">
            {panelPaths.length === 0 ? (
              <div className="text-gray-500 text-sm text-center py-8">No paths match this filter.</div>
            ) : (
              panelPaths.map((path, i) => {
                const sc = severityConfig[path.severity] ?? severityConfig.low;
                const isSelected = selectedPath === path;
                const hasFilter = scanHighlightedPaths.length > 0;
                const isHighlighted = hasFilter && scanHighlightedPaths.includes(path);
                return (
                  <button
                    key={i}
                    onClick={() => { setSelectedPath(isSelected ? null : path); setSelectedNode(null); setScanHighlightedPaths([]); setSelectedEdge(null); }}
                    className={`w-full text-left border rounded-xl p-4 transition-all ${
                      isSelected
                        ? "border-blue-500 bg-blue-50 dark:bg-blue-500/15 ring-2 ring-inset ring-blue-500/40 shadow-sm"
                        : isHighlighted
                        ? "border-amber-500/70 bg-amber-500/5 ring-1 ring-amber-500/40"
                        : hasFilter
                        ? "border-gray-200 dark:border-gray-800 opacity-40 pointer-events-none"
                        : "border-gray-200 dark:border-gray-800 hover:border-gray-700"
                    }`}
                    style={isSelected || isHighlighted ? {} : { background: "var(--surface)" }}
                  >
                    <div className="flex items-start justify-between gap-3 mb-2">
                      <div className="flex items-center gap-2">
                        <GitBranch size={13} className="text-gray-500 flex-shrink-0 mt-0.5" />
                        <span className="text-sm font-medium text-gray-900 dark:text-white leading-snug">{path.entry}</span>
                      </div>
                      <span className={`text-xs px-2 py-0.5 rounded border flex-shrink-0 font-medium ${sc.color} ${sc.bg} ${sc.border}`}>
                        {path.severity}
                      </span>
                    </div>
                    <div className="flex items-center gap-1.5 text-xs text-gray-500 ml-5">
                      <ChevronRight size={10} />
                      <span className="truncate">{path.target}</span>
                      {path.target_blast_radius !== undefined && blastBadge(path.target_blast_radius)}
                      <span className="flex-shrink-0">· {path.node_ids.length} hops</span>
                    </div>
                    {path.techniques.length > 0 && (
                      <div className="flex flex-wrap gap-1 mt-2 ml-5">
                        {path.techniques.slice(0, 3).map((t) => (
                          <a key={t} href={mitreUrl(t)} target="_blank" rel="noopener noreferrer" onClick={(e) => e.stopPropagation()} className="text-xs bg-white dark:bg-gray-800 text-orange-400 hover:text-orange-300 px-1.5 py-0.5 rounded font-mono transition-colors hover:underline underline-offset-2">{t}</a>
                        ))}
                      </div>
                    )}
                  </button>
                );
              })
            )}
            </div>
            </div>
          )}

          {/* Drag handle + collapse/expand button */}
          <div
            className="relative flex-shrink-0 flex items-stretch"
            style={{ width: 16 }}
          >
            <div
              onMouseDown={(e) => {
                if (panelCollapsed) return;
                isDragging.current = true;
                dragStartX.current = e.clientX;
                dragStartWidth.current = leftWidth;
                e.preventDefault();
              }}
              className={`w-1 mx-auto rounded-full transition-colors ${panelCollapsed ? "bg-transparent" : "bg-white dark:bg-gray-800 hover:bg-blue-600/60 cursor-col-resize"}`}
            />
            <button
              onClick={() => setPanelCollapsed((c) => !c)}
              className="absolute top-3 left-1/2 -translate-x-1/2 w-5 h-5 rounded-full bg-white dark:bg-gray-800 border border-gray-300 dark:border-gray-700 flex items-center justify-center text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:border-gray-500 transition-colors z-10"
              title={panelCollapsed ? "Expand panel" : "Collapse panel"}
            >
              {panelCollapsed ? <PanelLeftOpen size={11} /> : <PanelLeftClose size={11} />}
            </button>
          </div>

          {/* Main content: graph + right detail panel, or list view */}
          <div className="flex-1 flex min-w-0 min-h-0">
            {view === "graph" ? (
              <>
                {/* Graph canvas — full vertical height */}
                <div className="flex-1 min-h-0 rounded-xl overflow-hidden border border-gray-200 dark:border-gray-800">
                  <AttackGraph
                    nodes={displayedNodes}
                    edges={displayedEdges}
                    highlightNodeIds={highlightIds}
                    highlightEdges={highlightEdges}
                    onNodeClick={(node) => handleNodeClick(node as GraphNode)}
                    onEdgeClick={handleEdgeClick}
                    onPaneClick={handlePaneClick}
                    layout={layout}
                    colorMode={colorMode}
                  />
                </div>

                {/* Right panel drag handle + toggle button */}
                <div className="relative flex-shrink-0 flex items-stretch" style={{ width: 16 }}>
                  <div
                    onMouseDown={(e) => {
                      if (rightPanelCollapsed) return;
                      isRightDragging.current = true;
                      dragStartX.current = e.clientX;
                      dragStartWidth.current = rightWidth;
                      e.preventDefault();
                    }}
                    className={`w-1 mx-auto rounded-full transition-colors ${rightPanelCollapsed ? "bg-transparent" : "bg-white dark:bg-gray-800 hover:bg-blue-600/60 cursor-col-resize"}`}
                  />
                  <button
                    onClick={() => setRightPanelCollapsed((c) => !c)}
                    className="absolute top-3 left-1/2 -translate-x-1/2 w-5 h-5 rounded-full bg-white dark:bg-gray-800 border border-gray-300 dark:border-gray-700 flex items-center justify-center text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:border-gray-500 transition-colors z-10"
                    title={rightPanelCollapsed ? "Expand details panel" : "Collapse details panel"}
                  >
                    {rightPanelCollapsed ? <ChevronLeft size={11} /> : <ChevronRight size={11} />}
                  </button>
                </div>

                {/* Right detail panel */}
                {!rightPanelCollapsed && (
                  <div className="flex-shrink-0 rounded-xl border border-gray-200 dark:border-gray-800 overflow-hidden" style={{ width: rightWidth, background: "var(--surface)" }}>
                    {selectedNode ? (
                      <NodeDetailPanel node={selectedNode} graphData={graphData} onClose={() => setSelectedNode(null)} severityConfig={severityConfig} />
                    ) : selectedEdge ? (
                      <EdgeDetailPanel edge={selectedEdge} graphData={graphData} onClose={() => setSelectedEdge(null)} severityConfig={severityConfig} />
                    ) : selectedPath ? (
                      <div className="p-5 overflow-y-auto h-full">
                        <div className="flex items-start justify-between mb-4">
                          <div>
                            <div className="flex items-center gap-2 mb-1">
                              <span className={`text-xs px-1.5 py-0.5 rounded border font-medium ${(severityConfig[selectedPath.severity] ?? severityConfig.low).color} ${(severityConfig[selectedPath.severity] ?? severityConfig.low).bg} ${(severityConfig[selectedPath.severity] ?? severityConfig.low).border}`}>{selectedPath.severity}</span>
                            </div>
                            <div className="text-sm font-semibold text-gray-900 dark:text-white leading-snug">{selectedPath.entry} → {selectedPath.target}</div>
                          </div>
                          <button onClick={() => setSelectedPath(null)} className="text-gray-500 hover:text-gray-700 dark:hover:text-gray-300 text-xl leading-none ml-3">×</button>
                        </div>
                        <div className="space-y-1 mb-4">
                          {selectedPath.node_ids.map((nid, i) => {
                            const node = graphData.nodes.find((n) => n.id === nid);
                            const isFirst = i === 0;
                            const isLast = i === selectedPath.node_ids.length - 1;
                            const nextNid = selectedPath.node_ids[i + 1];
                            const edge = nextNid ? graphData.edges.find((e) => e.source === nid && e.target === nextNid) : null;
                            return (
                              <div key={nid}>
                                <div className="flex items-center gap-2">
                                  <div className={`w-5 h-5 rounded-full flex items-center justify-center text-xs font-bold flex-shrink-0 ${isFirst ? "bg-orange-600 text-white" : isLast ? "bg-red-600 text-white" : "bg-gray-200 dark:bg-gray-700 text-gray-700 dark:text-gray-300"}`}>{i + 1}</div>
                                  <div className={`flex-1 px-2 py-1 rounded text-xs border ${isFirst ? "border-orange-600/30 bg-orange-600/10 text-orange-700 dark:text-orange-300" : isLast ? "border-red-600/30 bg-red-600/10 text-red-700 dark:text-red-300" : "border-gray-300 dark:border-gray-700 bg-white dark:bg-gray-800 text-gray-700 dark:text-gray-300"}`}>
                                    <span className="font-medium">{node?.name ?? nid}</span>
                                    {node?.type && <span className="opacity-60 ml-1.5">{node.type}</span>}
                                  </div>
                                </div>
                                {!isLast && edge?.protocols && edge.protocols.length > 0 && (
                                  <div className="flex gap-1 ml-7 my-0.5">
                                    {edge.protocols.map((p) => (
                                      <span key={p} className="text-xs font-mono text-gray-500 bg-white dark:bg-gray-800 border border-gray-300 dark:border-gray-700 px-1 py-0.5 rounded">{p}</span>
                                    ))}
                                  </div>
                                )}
                              </div>
                            );
                          })}
                        </div>
                        {selectedPath.techniques.length > 0 && (
                          <div>
                            <div className="text-xs text-gray-500 uppercase mb-2">Techniques ({selectedPath.techniques.length})</div>
                            <div className="space-y-2">
                              {selectedPath.techniques.map((t) => {
                                const info = getMitreTechnique(t);
                                return (
                                  <div key={t} className="rounded-lg border border-gray-200 dark:border-gray-700 bg-gray-50 dark:bg-gray-800/60 p-2">
                                    <div className="flex items-center gap-2 mb-0.5">
                                      <span className="font-mono text-xs font-bold text-blue-700 dark:text-blue-400 flex-shrink-0">{t}</span>
                                      {info && <span className="text-xs px-1 py-0.5 rounded bg-gray-200 dark:bg-gray-700 text-gray-600 dark:text-gray-400 truncate">{info.tactic}</span>}
                                    </div>
                                    {info ? (
                                      <>
                                        <div className="text-xs font-semibold text-gray-900 dark:text-gray-100 mb-0.5">{info.name}</div>
                                        <div className="text-xs text-gray-500 dark:text-gray-400 leading-relaxed">{info.description}</div>
                                      </>
                                    ) : (
                                      <a href={`https://attack.mitre.org/techniques/${t.replace(".", "/")}`} target="_blank" rel="noreferrer" className="text-xs text-blue-600 dark:text-blue-400 hover:underline">View on MITRE ATT&CK ↗</a>
                                    )}
                                  </div>
                                );
                              })}
                            </div>
                          </div>
                        )}
                      </div>
                    ) : scanHighlightedPaths.length > 0 ? (
                      <div className="flex flex-col items-center justify-center h-full text-center p-8">
                        <div className="w-10 h-10 rounded-full bg-amber-100 dark:bg-amber-900/30 flex items-center justify-center mb-3">
                          <GitBranch size={16} className="text-amber-600 dark:text-amber-400" />
                        </div>
                        <p className="text-gray-900 dark:text-white text-sm font-medium">{scanHighlightedPaths.length} path{scanHighlightedPaths.length !== 1 ? "s" : ""} highlighted</p>
                        <p className="text-gray-500 dark:text-gray-400 text-xs mt-1">Click a highlighted path in the left panel to see its details</p>
                      </div>
                    ) : (
                      <div className="flex flex-col items-center justify-center h-full text-center p-8">
                        <div className="w-10 h-10 rounded-full bg-gray-100 dark:bg-gray-800 flex items-center justify-center mb-3">
                          <Filter size={16} className="text-gray-400" />
                        </div>
                        <p className="text-gray-500 dark:text-gray-400 text-sm">Click a path, node, or edge</p>
                        <p className="text-gray-500 dark:text-gray-600 text-xs mt-1">to see details here</p>
                      </div>
                    )}
                  </div>
                )}
              </>
            ) : selectedPath ? (
              <div className="border border-gray-200 dark:border-gray-800 rounded-xl p-6 flex-1 overflow-y-auto" style={{ background: "var(--surface)" }}>
                <div className="flex items-center justify-between mb-5">
                  <h2 className="font-semibold text-gray-900 dark:text-white">Attack Chain</h2>
                  <span className={`text-xs px-2 py-1 rounded border font-medium ${severityConfig[selectedPath.severity]?.color} ${severityConfig[selectedPath.severity]?.bg} ${severityConfig[selectedPath.severity]?.border}`}>
                    {selectedPath.severity}
                  </span>
                </div>
                <div className="mb-6">
                  {selectedPath.node_ids.map((nid, i) => {
                    const node = graphData.nodes.find((n) => n.id === nid);
                    const isFirst = i === 0;
                    const isLast = i === selectedPath.node_ids.length - 1;
                    const nextNid = selectedPath.node_ids[i + 1];
                    const edge = nextNid
                      ? graphData.edges.find((e) => e.source === nid && e.target === nextNid)
                      : null;
                    return (
                      <div key={nid}>
                        <div className="flex items-center gap-3">
                          <div className={`w-6 h-6 rounded-full flex items-center justify-center text-xs font-bold flex-shrink-0 ${
                            isFirst ? "bg-orange-600 text-white" :
                            isLast ? "bg-red-600 text-white" : "bg-gray-200 dark:bg-gray-700 text-gray-700 dark:text-gray-300"
                          }`}>
                            {i + 1}
                          </div>
                          <div className={`flex-1 px-3 py-2 rounded-lg text-sm border ${
                            isFirst ? "border-orange-600/30 bg-orange-600/10 text-orange-300" :
                            isLast ? "border-red-600/30 bg-red-600/10 text-red-300" :
                            "border-gray-300 dark:border-gray-700 bg-white dark:bg-gray-800 text-gray-700 dark:text-gray-300"
                          }`}>
                            <span className="font-medium">{node?.name ?? nid}</span>
                            <span className="text-xs opacity-60 ml-2">{node?.type}</span>
                            {node?.cvss_score ? (
                              <span className="text-xs opacity-60 ml-2">CVSS {node.cvss_score}</span>
                            ) : null}
                          </div>
                        </div>
                        {!isLast && (
                          <div className="flex items-center gap-2 ml-8 my-1">
                            <div className="w-px h-3 bg-gray-200 dark:bg-gray-700 mx-[11px]" />
                            {edge?.protocols && edge.protocols.length > 0 && (
                              <div className="flex gap-1">
                                {edge.protocols.map((p) => (
                                  <span key={p} className="text-xs font-mono text-gray-500 bg-white dark:bg-gray-800 border border-gray-300 dark:border-gray-700 px-1.5 py-0.5 rounded">
                                    {p}
                                  </span>
                                ))}
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
                {selectedPath.techniques.length > 0 && (
                  <div>
                    <div className="text-xs text-gray-500 uppercase mb-3">MITRE ATT&CK</div>
                    <div className="space-y-1.5">
                      {selectedPath.techniques.map((t, i) => {
                        const info = getMitreTechnique(t);
                        const url = `https://attack.mitre.org/techniques/${t.replace(".", "/")}`;
                        return (
                          <a key={i} href={url} target="_blank" rel="noreferrer"
                            className="flex items-center gap-2 px-2 py-1.5 rounded-lg hover:bg-gray-100 dark:hover:bg-gray-800 transition-colors group">
                            <AlertTriangle size={12} className="text-yellow-500 flex-shrink-0" />
                            <span className="font-mono text-xs font-bold text-blue-600 dark:text-blue-400 flex-shrink-0 group-hover:underline">{t}</span>
                            <span className="text-xs text-gray-600 dark:text-gray-400 truncate">{info ? `— ${info.name}` : "↗"}</span>
                          </a>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>
            ) : (
              <div className="border border-gray-200 dark:border-gray-800 rounded-xl flex-1 flex flex-col items-center justify-center text-center p-12" style={{ background: "var(--surface)" }}>
                <GitBranch size={32} className="text-gray-700 mb-4" />
                <p className="text-gray-500 text-sm mb-2">Select a path to see the attack chain</p>
                <p className="text-gray-500 dark:text-gray-600 text-xs">or switch to Graph view for the full network visualization</p>
              </div>
            )}
          </div>
        </div>
      ))}

    </div>
  );
}

export default function AttackPathsPage() {
  return (
    <Suspense fallback={<div className="flex items-center justify-center h-64 text-gray-500 text-sm">Loading...</div>}>
      <AttackPathsInner />
    </Suspense>
  );
}
