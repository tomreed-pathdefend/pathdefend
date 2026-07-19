"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { Shield, GitBranch, AlertTriangle, TrendingUp, CheckCircle, Clock, XCircle, RefreshCw, Network } from "lucide-react";
import { api, type Scan as ScanType } from "@/lib/api";

const statusIcon = (status: string) => {
  switch (status) {
    case "completed": return <CheckCircle size={14} className="text-green-400" />;
    case "running": return <Clock size={14} className="text-blue-400" />;
    case "failed": return <XCircle size={14} className="text-red-400" />;
    default: return <RefreshCw size={14} className="text-gray-500 dark:text-gray-400" />;
  }
};

const severityBadge = (severity: string) => {
  const styles: Record<string, string> = {
    critical: "bg-red-600/20 text-red-400 border-red-600/30",
    high: "bg-orange-600/20 text-orange-400 border-orange-600/30",
    medium: "bg-yellow-600/20 text-yellow-400 border-yellow-600/30",
  };
  return (
    <span className={`text-xs px-2 py-0.5 rounded border font-medium ${styles[severity] ?? ""}`}>
      {severity}
    </span>
  );
};

function timeAgo(isoStr: string | null): string {
  if (!isoStr) return "—";
  // Ensure UTC interpretation — backend stores UTC without "Z" suffix
  const normalized = isoStr.endsWith("Z") || isoStr.includes("+") ? isoStr : isoStr + "Z";
  const diff = Date.now() - new Date(normalized).getTime();
  if (diff < 0) return "just now";
  const mins = Math.floor(diff / 60000);
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}

export default function DashboardPage() {
  const [scans, setScans] = useState<ScanType[]>([]);
  const [loading, setLoading] = useState(true);
  const [traversalPaths, setTraversalPaths] = useState<Array<{ id: string; pattern_id: string; severity: string }>>([]);

  useEffect(() => {
    api.getScans()
      .then(setScans)
      .catch(() => {})
      .finally(() => setLoading(false));
    api.listAttackPaths()
      .then(setTraversalPaths)
      .catch(() => {});
  }, []);

  const completed = scans.filter((s) => s.status === "completed");

  // Use most recent cycle (last 5 scans) for current-state metrics —
  // avoids double-counting the same assets/paths across repeated weekly cycles
  const sortedCompleted = [...completed].sort((a, b) => {
    const ta = a.created_at ? new Date(a.created_at + (a.created_at.endsWith("Z") ? "" : "Z")).getTime() : 0;
    const tb = b.created_at ? new Date(b.created_at + (b.created_at.endsWith("Z") ? "" : "Z")).getTime() : 0;
    return tb - ta;
  });
  const latestCycle = sortedCompleted.slice(0, 5);

  const totalAssets = latestCycle.reduce((sum, s) => sum + (s.result_summary.assets_discovered ?? 0), 0);
  const totalEdges = completed.reduce((sum, s) => sum + (s.result_summary.connections_found ?? 0), 0);

  // Seed scans stored attack paths as name="AP-K12-001" (id as name),
  // while real uploads store the display name. Normalize both to display name.
  const AP_K12_DISPLAY: Record<string, string> = {
    "AP-K12-001": "Staff Phishing → AD → FERPA Data Breach",
    "AP-K12-002": "Vendor VPN → Ransomware (PowerSchool-style)",
    "AP-K12-003": "Unpatched SIS → Direct Database Dump",
    "AP-K12-004": "Student Device → Administrative Network Pivot",
  };
  const normalizePathName = (p: { name?: string; id?: string }): string => {
    const raw = p.name || p.id || "";
    return AP_K12_DISPLAY[raw] || raw;
  };

  // Use live traversal count from GET /api/v1/attack-paths/ (real Neo4j paths).
  // Falls back to scan result_summary dedup if the traversal endpoint hasn't loaded yet.
  const uniquePaths = traversalPaths.length > 0
    ? traversalPaths.length
    : (() => {
        const names = new Set<string>();
        for (const s of completed)
          for (const p of s.result_summary.attack_paths ?? [])
            names.add(normalizePathName(p));
        return names.size;
      })();
  const uniqueCritical = traversalPaths.length > 0
    ? traversalPaths.filter(p => p.severity === "critical").length
    : (() => {
        const names = new Set<string>();
        for (const s of completed)
          for (const p of s.result_summary.attack_paths ?? [])
            if (p.severity === "critical") names.add(normalizePathName(p));
        return names.size;
      })();

  const stats = [
    { label: "Attack Paths", value: loading ? "—" : String(uniquePaths), icon: GitBranch, color: "text-orange-400", bg: "bg-orange-600/10", href: "/attack-paths" },
    { label: "Critical Paths", value: loading ? "—" : String(uniqueCritical), icon: AlertTriangle, color: "text-red-400", bg: "bg-red-600/10", href: "/attack-paths" },
    { label: "Assets Scanned", value: loading ? "—" : String(totalAssets), icon: Shield, color: "text-green-400", bg: "bg-green-600/10", href: "/inventory" },
    { label: "Network Edges", value: loading ? "—" : String(totalEdges), icon: Network, color: "text-cyan-400", bg: "bg-cyan-600/10", href: "/network" },
  ];

  // Most recent 5 scans
  const recentScans = sortedCompleted.slice(0, 5);

  // Top unique critical/high paths with scan context for linking
  const seenPathNames = new Set<string>();
  const topPaths: Array<{ name: string; severity: string; scanId: string; scanName: string }> = [];
  for (const s of sortedCompleted) {
    for (const p of s.result_summary.attack_paths ?? []) {
      const displayName = normalizePathName(p);
      if ((p.severity === "critical" || p.severity === "high") && !seenPathNames.has(displayName)) {
        seenPathNames.add(displayName);
        topPaths.push({ name: displayName, severity: p.severity, scanId: s.id, scanName: s.name });
        if (topPaths.length >= 4) break;
      }
    }
    if (topPaths.length >= 4) break;
  }

  return (
    <div>
      <div className="mb-8">
        <h1 className="text-2xl font-bold text-gray-900 dark:text-white mb-1">Dashboard</h1>
        <p className="text-gray-500 dark:text-gray-400 text-sm">Overview of your attack surface and security posture.</p>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 mb-8">
        {stats.map(({ label, value, icon: Icon, color, bg, href }) => (
          <Link key={label} href={href} className="border border-gray-200 dark:border-gray-800 rounded-xl p-5 hover:border-gray-600 transition-colors block" style={{ background: "var(--surface)" }}>
            <div className={`w-9 h-9 rounded-lg ${bg} flex items-center justify-center mb-3`}>
              <Icon className={color} size={18} />
            </div>
            <div className="text-2xl font-bold text-gray-900 dark:text-white mb-0.5">{value}</div>
            <div className="text-sm text-gray-500 dark:text-gray-400">{label}</div>
          </Link>
        ))}
      </div>

      <div className="grid lg:grid-cols-2 gap-6">
        {/* Recent Scans */}
        <div className="border border-gray-200 dark:border-gray-800 rounded-xl" style={{ background: "var(--surface)" }}>
          <div className="px-5 py-4 border-b border-gray-200 dark:border-gray-800 flex items-center justify-between">
            <h2 className="font-semibold text-gray-900 dark:text-white">Recent Scans</h2>
            <Link href="/scans" className="text-xs text-blue-400 hover:text-blue-300">View all</Link>
          </div>
          <div className="divide-y divide-gray-100 dark:divide-gray-800">
            {loading ? (
              <div className="px-5 py-8 text-center text-gray-500 text-sm">Loading...</div>
            ) : recentScans.length === 0 ? (
              <div className="px-5 py-8 text-center text-gray-500 text-sm">No scans yet. <Link href="/scans" className="text-blue-400 hover:text-blue-300">Create one</Link></div>
            ) : (
              recentScans.map((scan) => (
                <Link key={scan.id} href={`/scans/${scan.id}`} className="px-5 py-4 flex items-center justify-between hover:bg-gray-100/30 dark:hover:bg-gray-800/30 transition-colors block">
                  <div className="flex items-center gap-3">
                    {statusIcon(scan.status)}
                    <div>
                      <div className="text-sm font-medium text-gray-900 dark:text-white">{scan.name}</div>
                      <div className="text-xs text-gray-500 uppercase">{scan.provider} · {timeAgo(scan.created_at)}</div>
                    </div>
                  </div>
                  <div className="text-right">
                    {scan.status === "completed" ? (() => {
                      const paths = scan.result_summary.attack_paths_found ?? 0;
                      const assets = scan.result_summary.assets_discovered ?? 0;
                      if (paths > 0) return <div className="text-sm font-medium text-gray-900 dark:text-white">{paths} paths</div>;
                      if (assets > 0) return <div className="text-sm text-gray-500">{assets} assets</div>;
                      return <div className="text-sm text-gray-500 dark:text-gray-600">—</div>;
                    })() : (
                      <div className="text-sm text-gray-500 capitalize">{scan.status}</div>
                    )}
                  </div>
                </Link>
              ))
            )}
          </div>
        </div>

        {/* Top Attack Paths */}
        <div className="border border-gray-200 dark:border-gray-800 rounded-xl" style={{ background: "var(--surface)" }}>
          <div className="px-5 py-4 border-b border-gray-200 dark:border-gray-800 flex items-center justify-between">
            <h2 className="font-semibold text-gray-900 dark:text-white">Top Attack Paths</h2>
            <Link href="/attack-paths" className="text-xs text-blue-400 hover:text-blue-300">View all</Link>
          </div>
          <div className="divide-y divide-gray-100 dark:divide-gray-800">
            {loading ? (
              <div className="px-5 py-8 text-center text-gray-500 text-sm">Loading...</div>
            ) : topPaths.length === 0 ? (
              <div className="px-5 py-8 text-center text-gray-500 text-sm">No critical paths found yet.</div>
            ) : (
              topPaths.map((item, i) => (
                <Link
                  key={i}
                  href={`/attack-paths?scan=${item.scanId}`}
                  className="px-5 py-4 flex items-center justify-between gap-4 hover:bg-gray-100/30 dark:hover:bg-gray-800/30 transition-colors block"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <TrendingUp size={14} className="text-gray-500 flex-shrink-0" />
                    <div className="text-sm text-gray-700 dark:text-gray-300 truncate">{item.name}</div>
                  </div>
                  <div className="flex items-center gap-3 flex-shrink-0">
                    {severityBadge(item.severity)}
                  </div>
                </Link>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
