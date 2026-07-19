"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { TrendingUp, Shield, ArrowUp, ArrowDown, Server, Users, Bug, Bell, Network } from "lucide-react";
import {
  ComposedChart,
  LineChart,
  Line,
  AreaChart,
  Area,
  Bar,
  CartesianGrid,
  XAxis,
  YAxis,
  Tooltip,
  ReferenceLine,
  Legend,
  ResponsiveContainer,
} from "recharts";
import { api, type DailySnapshotSummary } from "@/lib/api";
import { useTheme } from "@/lib/theme";

const RANGE_OPTIONS = [
  { label: "30 days", value: 30 },
  { label: "60 days", value: 60 },
  { label: "90 days", value: 90 },
];

function riskColor(score: number) {
  if (score >= 8) return "text-red-400";
  if (score >= 5) return "text-orange-400";
  if (score >= 3) return "text-yellow-400";
  return "text-green-400";
}

function fmtDate(iso: string) {
  return new Date(iso + "T00:00:00").toLocaleDateString("en-US", {
    month: "short",
    day: "numeric",
  });
}

export default function TrendsPage() {
  const router = useRouter();
  const { theme } = useTheme();
  const isDark = theme === "dark";
  const chartAxisProps = {
    tick: { fill: isDark ? "#9ca3af" : "#6b7280", fontSize: 11 },
    tickLine: false,
    axisLine: false,
  };
  const tooltipStyle = {
    contentStyle: {
      background: isDark ? "#111827" : "#ffffff",
      border: `1px solid ${isDark ? "#374151" : "#e5e7eb"}`,
      borderRadius: 8,
      color: isDark ? "#f3f4f6" : "#111827",
    },
  };
  const gridColor = isDark ? "#1f2937" : "#e5e7eb";

  const [days, setDays] = useState(30);
  const [snapshots, setSnapshots] = useState<DailySnapshotSummary[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    setLoading(true);
    api
      .getDailySnapshots(days)
      .then(setSnapshots)
      .catch(() => {})
      .finally(() => setLoading(false));
  }, [days]);

  const latest = snapshots[0] ?? null;
  const last7 = snapshots.slice(0, 7);
  const newThisWeek = last7.reduce((s, d) => s + d.new_paths_count, 0);
  const resolvedThisWeek = last7.reduce((s, d) => s + d.resolved_paths_count, 0);

  const stats = [
    {
      label: "Attack Paths",
      value: loading ? "—" : String(latest?.attack_path_count ?? 0),
      sub: newThisWeek > 0 ? `+${newThisWeek} this week` : resolvedThisWeek > 0 ? `-${resolvedThisWeek} resolved` : "no change",
      icon: Shield,
      color: "text-red-400",
      bg: "bg-red-600/10",
      href: "/attack-paths",
    },
    {
      label: "Risk Score",
      value: loading ? "—" : latest ? latest.risk_score.toFixed(1) : "0.0",
      sub: "out of 10.0",
      icon: TrendingUp,
      color: latest ? riskColor(latest.risk_score) : "text-gray-500 dark:text-gray-400",
      bg: "bg-orange-600/10",
      href: "/attack-paths",
    },
    {
      label: "Assets",
      value: loading ? "—" : (latest?.assets_total ?? 0).toLocaleString(),
      sub: "endpoints & servers",
      icon: Server,
      color: "text-blue-400",
      bg: "bg-blue-600/10",
      href: "/inventory",
    },
    {
      label: "Identities",
      value: loading ? "—" : (latest?.identities_total ?? 0).toLocaleString(),
      sub: "users & accounts",
      icon: Users,
      color: "text-purple-400",
      bg: "bg-purple-600/10",
      href: "/inventory",
    },
    {
      label: "Vulnerabilities",
      value: loading ? "—" : (latest?.vulnerabilities_total ?? 0).toLocaleString(),
      sub: "unique CVEs",
      icon: Bug,
      color: "text-orange-400",
      bg: "bg-orange-600/10",
      href: "/vulnerabilities",
    },
    {
      label: "Alerts",
      value: loading ? "—" : (latest?.alerts_total ?? 0).toLocaleString(),
      sub: "active detections",
      icon: Bell,
      color: "text-yellow-400",
      bg: "bg-yellow-600/10",
      href: "/alerts",
    },
    {
      label: "Network Edges",
      value: loading ? "—" : (latest?.edges_total ?? 0).toLocaleString(),
      sub: "graph connections",
      icon: Network,
      color: "text-cyan-400",
      bg: "bg-cyan-600/10",
      href: "/network",
    },
    {
      label: "New Paths (7d)",
      value: loading ? "—" : String(newThisWeek),
      sub: `${resolvedThisWeek} resolved`,
      icon: ArrowUp,
      color: newThisWeek > 0 ? "text-red-400" : "text-green-400",
      bg: newThisWeek > 0 ? "bg-red-600/10" : "bg-green-600/10",
      href: "/attack-paths",
    },
  ];

  // Chart data — oldest first
  const chartData = [...snapshots].reverse().map((s) => ({
    date: fmtDate(s.snapshot_date),
    raw_date: s.snapshot_date,
    paths: s.attack_path_count,
    new: s.new_paths_count,
    resolved: -s.resolved_paths_count,
    risk: s.risk_score,
    assets: s.assets_total,
    identities: s.identities_total,
    edges: s.edges_total,
    vulns: s.vulnerabilities_total,
    alerts: s.alerts_total,
  }));

  const tableRows = snapshots;

  return (
    <div className="p-6 space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-900 dark:text-white">Trends</h1>
          <p className="text-gray-500 dark:text-gray-400 text-sm mt-1">Daily security posture — aggregate of all scans per day</p>
        </div>
        <div className="flex gap-1 bg-gray-50 dark:bg-gray-900 border border-gray-200 dark:border-gray-800 rounded-lg p-1">
          {RANGE_OPTIONS.map((opt) => (
            <button
              key={opt.value}
              onClick={() => setDays(opt.value)}
              className={`px-3 py-1.5 rounded text-sm font-medium transition-colors ${
                days === opt.value
                  ? "bg-blue-600 text-white"
                  : "text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white"
              }`}
            >
              {opt.label}
            </button>
          ))}
        </div>
      </div>

      {/* Stats grid — 4 cols */}
      <div className="grid grid-cols-4 gap-4">
        {stats.map(({ label, value, sub, icon: Icon, color, bg, href }) => (
          <Link
            key={label}
            href={href}
            className="rounded-xl border border-gray-200 dark:border-gray-800 p-4 block hover:border-gray-300 dark:hover:border-gray-700 hover:bg-gray-100/30 dark:hover:bg-gray-800/30 transition-colors"
            style={{ background: "var(--surface)" }}
          >
            <div className="flex items-center gap-2 mb-3">
              <div className={`p-1.5 rounded-lg ${bg}`}>
                <Icon size={15} className={color} />
              </div>
              <span className="text-gray-500 dark:text-gray-400 text-xs font-medium">{label}</span>
            </div>
            <p className={`text-2xl font-bold ${color}`}>{value}</p>
            <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">{sub}</p>
          </Link>
        ))}
      </div>

      {/* Attack Paths Timeline */}
      <div className="rounded-xl border border-gray-200 dark:border-gray-800 p-5" style={{ background: "var(--surface)" }}>
        <h2 className="text-gray-900 dark:text-white font-semibold mb-1">Attack Paths Timeline</h2>
        <p className="text-gray-500 text-xs mb-4">
          Daily path count · new (green bars) · resolved (red bars)
        </p>
        {loading ? (
          <div className="h-48 flex items-center justify-center text-gray-500 text-sm">Loading…</div>
        ) : chartData.length === 0 ? (
          <div className="h-48 flex items-center justify-center text-gray-500 text-sm">
            No snapshot data yet — upload scans to generate daily snapshots.
          </div>
        ) : (
          <ResponsiveContainer width="100%" height={220}>
            <ComposedChart data={chartData}>
              <CartesianGrid strokeDasharray="3 3" stroke={gridColor} />
              <XAxis dataKey="date" {...chartAxisProps} />
              <YAxis {...chartAxisProps} />
              <Tooltip
                {...tooltipStyle}
                formatter={(value, name) => {
                  const n = Number(value);
                  if (name === "resolved") return [Math.abs(n), "Resolved"];
                  return [n, name === "paths" ? "Total Paths" : name === "new" ? "New" : String(name)];
                }}
              />
              <Bar dataKey="new" fill="#22c55e" opacity={0.7} name="New" stackId="diff" />
              <Bar dataKey="resolved" fill="#ef4444" opacity={0.7} name="Resolved" stackId="diff" />
              <Line type="monotone" dataKey="paths" stroke="#60a5fa" strokeWidth={2} dot={false} name="paths" />
            </ComposedChart>
          </ResponsiveContainer>
        )}
      </div>

      {/* Risk Score */}
      <div className="rounded-xl border border-gray-200 dark:border-gray-800 p-5" style={{ background: "var(--surface)" }}>
        <h2 className="text-gray-900 dark:text-white font-semibold mb-4">Risk Score</h2>
        {loading ? (
          <div className="h-36 flex items-center justify-center text-gray-500 text-sm">Loading…</div>
        ) : (
          <ResponsiveContainer width="100%" height={160}>
            <LineChart data={chartData}>
              <CartesianGrid strokeDasharray="3 3" stroke={gridColor} />
              <XAxis dataKey="date" {...chartAxisProps} />
              <YAxis domain={[0, 10]} {...chartAxisProps} />
              <Tooltip {...tooltipStyle} />
              <ReferenceLine y={7.5} stroke="#ef4444" strokeDasharray="4 4" label={{ value: "High", fill: "#ef4444", fontSize: 10 }} />
              <Line type="monotone" dataKey="risk" stroke="#f87171" strokeWidth={2} dot={false} name="Risk Score" />
            </LineChart>
          </ResponsiveContainer>
        )}
      </div>

      {/* Assets, Identities & Edges */}
      <div className="rounded-xl border border-gray-200 dark:border-gray-800 p-5" style={{ background: "var(--surface)" }}>
        <h2 className="text-gray-900 dark:text-white font-semibold mb-1">Attack Surface</h2>
        <p className="text-gray-500 text-xs mb-4">Assets · Identities · Network edges over time</p>
        {loading ? (
          <div className="h-36 flex items-center justify-center text-gray-500 text-sm">Loading…</div>
        ) : (
          <ResponsiveContainer width="100%" height={180}>
            <AreaChart data={chartData}>
              <CartesianGrid strokeDasharray="3 3" stroke={gridColor} />
              <XAxis dataKey="date" {...chartAxisProps} />
              <YAxis {...chartAxisProps} />
              <Tooltip {...tooltipStyle} />
              <Legend wrapperStyle={{ fontSize: 11, color: isDark ? "#9ca3af" : "#6b7280" }} />
              <Area type="monotone" dataKey="assets" stroke="#60a5fa" strokeWidth={2} fill="rgba(96,165,250,0.10)" name="Assets" />
              <Area type="monotone" dataKey="identities" stroke="#a78bfa" strokeWidth={2} fill="rgba(167,139,250,0.08)" name="Identities" />
              <Area type="monotone" dataKey="edges" stroke="#22d3ee" strokeWidth={1.5} fill="rgba(34,211,238,0.06)" strokeDasharray="4 2" name="Edges" />
            </AreaChart>
          </ResponsiveContainer>
        )}
      </div>

      {/* Vulns & Alerts */}
      <div className="rounded-xl border border-gray-200 dark:border-gray-800 p-5" style={{ background: "var(--surface)" }}>
        <h2 className="text-gray-900 dark:text-white font-semibold mb-1">Vulnerabilities &amp; Alerts</h2>
        <p className="text-gray-500 text-xs mb-4">Unique CVEs and active detections over time</p>
        {loading ? (
          <div className="h-36 flex items-center justify-center text-gray-500 text-sm">Loading…</div>
        ) : (
          <ResponsiveContainer width="100%" height={160}>
            <LineChart data={chartData}>
              <CartesianGrid strokeDasharray="3 3" stroke={gridColor} />
              <XAxis dataKey="date" {...chartAxisProps} />
              <YAxis {...chartAxisProps} />
              <Tooltip {...tooltipStyle} />
              <Legend wrapperStyle={{ fontSize: 11, color: isDark ? "#9ca3af" : "#6b7280" }} />
              <Line type="monotone" dataKey="vulns" stroke="#fb923c" strokeWidth={2} dot={false} name="Vulnerabilities" />
              <Line type="monotone" dataKey="alerts" stroke="#facc15" strokeWidth={2} dot={false} name="Alerts" />
            </LineChart>
          </ResponsiveContainer>
        )}
      </div>

      {/* Daily log table */}
      <div id="daily-log" className="rounded-xl border border-gray-200 dark:border-gray-800 overflow-hidden" style={{ background: "var(--surface)" }}>
        <div className="px-5 py-4 border-b border-gray-200 dark:border-gray-800">
          <h2 className="text-gray-900 dark:text-white font-semibold">Daily Log</h2>
          <p className="text-xs text-gray-500 dark:text-gray-400 mt-0.5">Click a row to view that day&apos;s attack paths</p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-gray-500 text-xs uppercase tracking-wide border-b border-gray-200 dark:border-gray-800">
                <th className="px-4 py-3 text-left">Date</th>
                <th className="px-4 py-3 text-right">Scans</th>
                <th className="px-4 py-3 text-right">Risk</th>
                <th className="px-4 py-3 text-right">Paths</th>
                <th className="px-4 py-3 text-right">±</th>
                <th className="px-4 py-3 text-right">Assets</th>
                <th className="px-4 py-3 text-right">Identities</th>
                <th className="px-4 py-3 text-right">Vulns</th>
                <th className="px-4 py-3 text-right">Alerts</th>
                <th className="px-4 py-3 text-right">Edges</th>
                <th className="px-4 py-3 text-right">Errors</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={11} className="px-5 py-8 text-center text-gray-500">Loading…</td>
                </tr>
              ) : tableRows.length === 0 ? (
                <tr>
                  <td colSpan={11} className="px-5 py-8 text-center text-gray-500">
                    No snapshot data yet — upload scans to generate daily snapshots.
                  </td>
                </tr>
              ) : (
                tableRows.map((s) => {
                  const delta = s.new_paths_count - s.resolved_paths_count;
                  return (
                    <tr
                      key={s.snapshot_date}
                      onClick={() => router.push(`/attack-paths?date=${s.snapshot_date}`)}
                      className="border-b border-gray-200 dark:border-gray-800/50 last:border-0 hover:bg-gray-100/30 dark:hover:bg-gray-800/30 cursor-pointer transition-colors"
                    >
                      <td className="px-4 py-3 text-gray-900 dark:text-white text-xs font-mono">{s.snapshot_date}</td>
                      <td className="px-4 py-3 text-right text-gray-700 dark:text-gray-300">{s.scan_count}</td>
                      <td className={`px-4 py-3 text-right font-semibold ${riskColor(s.risk_score)}`}>
                        {s.risk_score.toFixed(1)}
                      </td>
                      <td className="px-4 py-3 text-right font-medium text-gray-900 dark:text-white">{s.attack_path_count}</td>
                      <td className={`px-4 py-3 text-right font-medium text-xs ${
                        delta > 0 ? "text-red-400" : delta < 0 ? "text-green-400" : "text-gray-500"
                      }`}>
                        {delta > 0 ? `+${delta}` : delta < 0 ? String(delta) : "—"}
                      </td>
                      <td className="px-4 py-3 text-right text-gray-700 dark:text-gray-300">{s.assets_total.toLocaleString()}</td>
                      <td className="px-4 py-3 text-right text-gray-700 dark:text-gray-300">{s.identities_total.toLocaleString()}</td>
                      <td className="px-4 py-3 text-right text-gray-700 dark:text-gray-300">{s.vulnerabilities_total.toLocaleString()}</td>
                      <td className="px-4 py-3 text-right text-gray-700 dark:text-gray-300">{s.alerts_total.toLocaleString()}</td>
                      <td className="px-4 py-3 text-right text-gray-700 dark:text-gray-300">{s.edges_total.toLocaleString()}</td>
                      <td className={`px-4 py-3 text-right ${s.parse_errors > 0 ? "text-red-400" : "text-gray-500"}`}>
                        {s.parse_errors || "—"}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
