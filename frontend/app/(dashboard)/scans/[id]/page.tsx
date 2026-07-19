"use client";
import { useEffect, useState } from "react";
import { useParams, useRouter } from "next/navigation";
import Link from "next/link";
import {
  ArrowLeft, CheckCircle, Clock, XCircle, RefreshCw,
  AlertTriangle, Shield, GitBranch, Server, TrendingUp, Network,
  FileText, X,
} from "lucide-react";
import { api, type Scan } from "@/lib/api";
import RawFileModal from "@/components/RawFileModal";
import { nvdUrl } from "@/lib/cve";
import { mitreUrl } from "@/lib/mitre";

const statusConfig: Record<string, { icon: React.ReactNode; label: string; color: string }> = {
  completed: { icon: <CheckCircle size={14} />, label: "Completed", color: "text-green-400" },
  running:   { icon: <Clock size={14} />, label: "Running", color: "text-blue-400" },
  failed:    { icon: <XCircle size={14} />, label: "Failed", color: "text-red-400" },
  pending:   { icon: <RefreshCw size={14} />, label: "Pending", color: "text-gray-500 dark:text-gray-400" },
};

const severityBar = (label: string, count: number, total: number, color: string) => (
  <div key={label} className="flex items-center gap-3">
    <div className="w-16 text-xs text-gray-500 dark:text-gray-400 capitalize">{label}</div>
    <div className="flex-1 bg-white dark:bg-gray-800 rounded-full h-1.5">
      <div
        className={`h-1.5 rounded-full ${color}`}
        style={{ width: total > 0 ? `${Math.round((count / total) * 100)}%` : "0%" }}
      />
    </div>
    <div className="w-8 text-right text-xs text-gray-900 dark:text-white">{count}</div>
  </div>
);

export default function ScanDetailPage() {
  const params = useParams();
  const router = useRouter();
  const id = params?.id as string;

  const [scan, setScan] = useState<Scan | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [rawContent, setRawContent] = useState<string | null>(null);
  const [rawLoading, setRawLoading] = useState(false);
  const [rawError, setRawError] = useState("");

  useEffect(() => {
    if (!id) return;
    api.getScan(id)
      .then(async (scan) => {
        // Auto-backfill old scans that predate enriched result_summary fields.
        const rs = scan.result_summary;
        const parser = scan.config?.parser ?? "";
        const connParsers = ["cisco_meraki","fortigate","sonicwall","ubiquiti_unifi","vpc_flow","azure_nsg_flow","carbon_black_network","cortex_xdr_network"];
        const alertParsers = ["defender_alerts","crowdstrike_detections","sentinel","splunk","cortex_xdr_alerts"];
        const needsBackfill =
          scan.status === "completed" && (
            ((rs.assets_discovered ?? 0) > 0 && rs.top_assets == null) ||
            ((rs.vulnerabilities_found ?? 0) > 0 && rs.top_cves == null) ||
            (alertParsers.includes(parser) && rs.top_alerts == null) ||
            (connParsers.includes(parser) && rs.connections_found == null)
          );
        if (needsBackfill) {
          try {
            const backfilled = await api.backfillScan(id);
            setScan(backfilled);
          } catch {
            setScan(scan); // fall back to original if backfill fails
          }
        } else {
          setScan(scan);
        }
      })
      .catch(() => setError("Scan not found."))
      .finally(() => setLoading(false));
  }, [id]);

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64 text-gray-500 text-sm">
        Loading scan...
      </div>
    );
  }

  if (error || !scan) {
    return (
      <div className="flex flex-col items-center justify-center h-64 gap-4">
        <p className="text-gray-500 dark:text-gray-400">{error || "Scan not found."}</p>
        <Link href="/scans" className="text-blue-400 hover:text-blue-300 text-sm">Back to Scans</Link>
      </div>
    );
  }

  const sc = statusConfig[scan.status] ?? statusConfig.pending;
  const result = scan.result_summary;
  const vulns = result.vulnerabilities;
  const paths = result.attack_paths ?? [];

  const riskColor =
    (result.risk_score ?? 0) >= 7 ? "text-red-400" :
    (result.risk_score ?? 0) >= 4 ? "text-orange-400" :
    "text-green-400";

  return (
    <div>
      {/* Raw file modal */}
      {rawContent !== null && (
        <RawFileModal
          content={rawContent}
          filename={scan.config?.filename ?? "raw_scan.txt"}
          parser={scan.config?.parser ?? scan.provider}
          onClose={() => { setRawContent(null); setRawError(""); }}
        />
      )}

      {/* Header */}
      <div className="flex items-start justify-between mb-8">
        <div>
          <button
            onClick={() => router.back()}
            className="flex items-center gap-2 text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white text-sm mb-3 transition-colors"
          >
            <ArrowLeft size={14} /> Back to Scans
          </button>
          <h1 className="text-2xl font-bold text-gray-900 dark:text-white mb-1">{scan.name}</h1>
          <div className="flex items-center gap-3 text-sm text-gray-500 dark:text-gray-400">
            <span className="uppercase font-medium">{scan.provider}</span>
            <span>·</span>
            <span className={`flex items-center gap-1.5 ${sc.color}`}>{sc.icon} {sc.label}</span>
            {scan.created_at && (
              <>
                <span>·</span>
                <span>{new Date(scan.created_at).toLocaleString()}</span>
              </>
            )}
          </div>
        </div>
        <div className="flex items-center gap-3">
          {/* View raw file */}
          <button
            onClick={async () => {
              if (rawContent !== null) { setRawContent(null); return; }
              setRawLoading(true);
              setRawError("");
              try {
                const text = await api.getScanRaw(scan.id);
                setRawContent(text);
              } catch (e: unknown) {
                const msg = e instanceof Error ? e.message : String(e);
                setRawError(msg === "404" ? "Raw file not available for this scan." : "Failed to load raw file.");
              } finally {
                setRawLoading(false);
              }
            }}
            disabled={rawLoading}
            className="flex items-center gap-1.5 text-sm text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white border border-gray-300 dark:border-gray-700 px-3 py-1.5 rounded-lg transition-colors disabled:opacity-50"
          >
            <FileText size={14} />
            {rawLoading ? "Loading…" : "View raw file"}
          </button>
          {rawError && <span className="text-xs text-red-400">{rawError}</span>}
          {scan.status === "completed" && result.risk_score != null && (
            <div className="text-right border border-gray-200 dark:border-gray-800 rounded-xl p-4" style={{ background: "var(--surface)" }}>
              <div className="text-xs text-gray-500 mb-1">Risk Score</div>
              <div className={`text-4xl font-bold ${riskColor}`}>{result.risk_score}</div>
              <div className="text-xs text-gray-500 mt-0.5">/ 10</div>
            </div>
          )}
        </div>
      </div>

      {scan.status !== "completed" ? (
        <div className="border border-gray-200 dark:border-gray-800 rounded-xl p-12 flex flex-col items-center justify-center text-center" style={{ background: "var(--surface)" }}>
          {sc.icon && <div className={`mb-4 ${sc.color}`}>{sc.icon}</div>}
          <p className="text-gray-500 dark:text-gray-400">
            {scan.status === "pending" ? "Scan is queued and will start shortly." :
             scan.status === "running" ? "Scan is in progress. Results will appear when complete." :
             "This scan encountered an error. Please create a new scan."}
          </p>
        </div>
      ) : (
        <div className="space-y-6">
          {/* Summary cards */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            {[
              result.connections_found != null
                ? { label: "Network Connections", value: result.connections_found, icon: Network, color: "text-cyan-400", bg: "bg-cyan-600/10" }
                : result.vulnerabilities_found != null && result.vulnerabilities_found > 0
                  ? { label: "Vulnerabilities Found", value: result.vulnerabilities_found, icon: AlertTriangle, color: "text-yellow-400", bg: "bg-yellow-600/10" }
                  : result.alerts_found != null
                    ? { label: "Alerts Detected", value: result.alerts_found, icon: AlertTriangle, color: "text-orange-400", bg: "bg-orange-600/10" }
                    : { label: "Assets Discovered", value: result.assets_discovered ?? 0, icon: Server, color: "text-blue-400", bg: "bg-blue-600/10" },
              { label: "Attack Paths", value: result.attack_paths_found ?? 0, icon: GitBranch, color: "text-orange-400", bg: "bg-orange-600/10" },
              result.alerts_found != null
                ? { label: "Critical Alerts", value: result.alert_severity_breakdown?.critical ?? 0, icon: Shield, color: "text-red-400", bg: "bg-red-600/10" }
                : { label: "Critical Vulnerabilities", value: vulns?.critical ?? 0, icon: Shield, color: "text-red-400", bg: "bg-red-600/10" },
              { label: "Parse Errors", value: result.parse_errors ?? 0, icon: AlertTriangle, color: result.parse_errors ? "text-red-400" : "text-gray-500", bg: result.parse_errors ? "bg-red-600/10" : "bg-gray-600/10" },
            ].map(({ label, value, icon: Icon, color, bg }) => (
              <div key={label} className="border border-gray-200 dark:border-gray-800 rounded-xl p-5" style={{ background: "var(--surface)" }}>
                <div className={`w-9 h-9 rounded-lg ${bg} flex items-center justify-center mb-3`}>
                  <Icon className={color} size={18} />
                </div>
                <div className="text-2xl font-bold text-gray-900 dark:text-white mb-0.5">{value}</div>
                <div className="text-sm text-gray-500 dark:text-gray-400">{label}</div>
              </div>
            ))}
          </div>

          <div className="grid lg:grid-cols-2 gap-6">
            {/* Vulnerability breakdown */}
            {vulns && (
              <div className="border border-gray-200 dark:border-gray-800 rounded-xl p-6" style={{ background: "var(--surface)" }}>
                <h2 className="font-semibold text-gray-900 dark:text-white mb-5">Vulnerability Breakdown</h2>
                <div className="space-y-3">
                  {severityBar("critical", vulns.critical, vulns.total, "bg-red-500")}
                  {severityBar("high", vulns.high, vulns.total, "bg-orange-500")}
                  {severityBar("medium", vulns.medium, vulns.total, "bg-yellow-500")}
                  {severityBar("low", vulns.low, vulns.total, "bg-green-500")}
                </div>
              </div>
            )}

            {/* Alert severity breakdown */}
            {result.alert_severity_breakdown && (
              <div className="border border-gray-200 dark:border-gray-800 rounded-xl p-6" style={{ background: "var(--surface)" }}>
                <h2 className="font-semibold text-gray-900 dark:text-white mb-5">Alert Severity Breakdown</h2>
                <div className="space-y-3">
                  {severityBar("critical", result.alert_severity_breakdown.critical, result.alert_severity_breakdown.total, "bg-red-500")}
                  {severityBar("high", result.alert_severity_breakdown.high, result.alert_severity_breakdown.total, "bg-orange-500")}
                  {severityBar("medium", result.alert_severity_breakdown.medium, result.alert_severity_breakdown.total, "bg-yellow-500")}
                  {severityBar("low", result.alert_severity_breakdown.low, result.alert_severity_breakdown.total, "bg-green-500")}
                </div>
              </div>
            )}

            {/* Asset type breakdown */}
            {result.asset_type_breakdown && (
              <div className="border border-gray-200 dark:border-gray-800 rounded-xl p-6" style={{ background: "var(--surface)" }}>
                <h2 className="font-semibold text-gray-900 dark:text-white mb-5">Asset Type Breakdown</h2>
                <div className="space-y-2">
                  {Object.entries(result.asset_type_breakdown).sort(([,a],[,b]) => b-a).map(([type, count]) => (
                    <div key={type} className="flex items-center justify-between text-sm">
                      <span className="text-gray-500 dark:text-gray-400">{type}</span>
                      <span className="font-medium text-gray-900 dark:text-white">{count}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Protocol breakdown — shown for network traffic scans (Meraki, FortiGate, etc.) */}
            {result.protocol_breakdown && (
              <div className="border border-gray-200 dark:border-gray-800 rounded-xl p-6" style={{ background: "var(--surface)" }}>
                <h2 className="font-semibold text-gray-900 dark:text-white mb-1">Protocol Breakdown</h2>
                <p className="text-xs text-gray-500 mb-5">Unique allowed flows by protocol — each edge represents a lateral movement opportunity</p>
                <div className="space-y-3">
                  {Object.entries(result.protocol_breakdown)
                    .sort(([, a], [, b]) => b - a)
                    .map(([proto, count]) => {
                      const total = result.connections_found ?? 1;
                      const protoColors: Record<string, string> = {
                        SMB: "bg-red-500", RDP: "bg-orange-500", SQL: "bg-yellow-500",
                        SSH: "bg-green-500", LDAP: "bg-purple-500", Kerberos: "bg-blue-500",
                        HTTPS: "bg-cyan-500", HTTP: "bg-gray-400", API: "bg-indigo-400",
                      };
                      const color = protoColors[proto] ?? "bg-gray-500";
                      return severityBar(proto, count, total, color);
                    })}
                </div>
              </div>
            )}
          </div>

          {/* Asset Table — shown for asset-producing scans (Defender, AD, Google, Jamf, etc.) */}
          {result.top_assets && result.top_assets.length > 0 && (
            <div className="border border-gray-200 dark:border-gray-800 rounded-xl overflow-hidden" style={{ background: "var(--surface)" }}>
              <div className="px-6 py-4 border-b border-gray-200 dark:border-gray-800">
                <h2 className="font-semibold text-gray-900 dark:text-white">Assets Discovered</h2>
                <p className="text-xs text-gray-500 mt-0.5">{result.top_assets.length} of {result.assets_discovered} shown</p>
              </div>
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-gray-200 dark:border-gray-800 text-xs text-gray-500 uppercase">
                    <th className="text-left px-6 py-3 font-medium">Name</th>
                    <th className="text-left px-6 py-3 font-medium">Type</th>
                    <th className="text-left px-6 py-3 font-medium">Platform</th>
                    <th className="text-left px-6 py-3 font-medium">IP</th>
                    <th className="text-left px-6 py-3 font-medium">OS</th>
                    <th className="text-left px-6 py-3 font-medium w-24">Criticality</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-gray-100 dark:divide-gray-800">
                  {result.top_assets.map((asset, i) => {
                    const critColors: Record<string, string> = {
                      critical: "text-red-400 bg-red-600/10 border-red-600/30",
                      high: "text-orange-400 bg-orange-600/10 border-orange-600/30",
                      medium: "text-yellow-400 bg-yellow-600/10 border-yellow-600/30",
                      low: "text-gray-500 dark:text-gray-400 bg-gray-600/10 border-gray-600/30",
                    };
                    return (
                      <tr key={i} className="hover:bg-gray-100/30 dark:hover:bg-gray-800/30 transition-colors">
                        <td className="px-6 py-3 text-gray-900 dark:text-white font-medium max-w-xs truncate" title={asset.name}>{asset.name || "—"}</td>
                        <td className="px-6 py-3 text-gray-500 dark:text-gray-400">{asset.type}</td>
                        <td className="px-6 py-3 text-gray-500 dark:text-gray-400">{asset.platform !== "Unknown" ? asset.platform : "—"}</td>
                        <td className="px-6 py-3 text-gray-500 dark:text-gray-400 font-mono text-xs">{asset.ip || "—"}</td>
                        <td className="px-6 py-3 text-gray-500 text-xs max-w-xs truncate" title={asset.os}>{asset.os || "—"}</td>
                        <td className="px-6 py-3">
                          <span className={`text-xs px-2 py-0.5 rounded border font-medium capitalize ${critColors[asset.criticality.toLowerCase()] ?? ""}`}>
                            {asset.criticality}
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {/* Alerts Table — shown for alert-producing scans (Defender Alerts, CrowdStrike, etc.) */}
          {result.top_alerts && result.top_alerts.length > 0 && (
            <div className="border border-gray-200 dark:border-gray-800 rounded-xl overflow-hidden" style={{ background: "var(--surface)" }}>
              <div className="px-6 py-4 border-b border-gray-200 dark:border-gray-800">
                <h2 className="font-semibold text-gray-900 dark:text-white">Alerts Detected</h2>
                <p className="text-xs text-gray-500 mt-0.5">{result.top_alerts.length} of {result.alerts_found} shown</p>
              </div>
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-gray-200 dark:border-gray-800 text-xs text-gray-500 uppercase">
                    <th className="text-left px-6 py-3 font-medium">Technique</th>
                    <th className="text-left px-6 py-3 font-medium">Category</th>
                    <th className="text-left px-6 py-3 font-medium">Asset</th>
                    <th className="text-left px-6 py-3 font-medium w-24">Severity</th>
                    <th className="text-left px-6 py-3 font-medium w-20">Confidence</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-gray-100 dark:divide-gray-800">
                  {result.top_alerts.map((alert, i) => {
                    const sevColors: Record<string, string> = {
                      critical: "text-red-400 bg-red-600/10 border-red-600/30",
                      high: "text-orange-400 bg-orange-600/10 border-orange-600/30",
                      medium: "text-yellow-400 bg-yellow-600/10 border-yellow-600/30",
                      low: "text-gray-500 dark:text-gray-400 bg-gray-600/10 border-gray-600/30",
                    };
                    return (
                      <tr key={i} className="hover:bg-gray-100/30 dark:hover:bg-gray-800/30 transition-colors">
                        <td className="px-6 py-3 whitespace-nowrap">
                          {alert.technique ? (
                            <a href={mitreUrl(alert.technique)} target="_blank" rel="noopener noreferrer" className="font-mono text-blue-400 hover:text-blue-300 transition-colors hover:underline underline-offset-2">{alert.technique}</a>
                          ) : <span className="text-gray-600">—</span>}
                        </td>
                        <td className="px-6 py-3 text-gray-700 dark:text-gray-300">{alert.category || "—"}</td>
                        <td className="px-6 py-3 text-gray-500 dark:text-gray-400 font-mono text-xs max-w-xs truncate" title={alert.asset}>{alert.asset || "—"}</td>
                        <td className="px-6 py-3">
                          <span className={`text-xs px-2 py-0.5 rounded border font-medium capitalize ${sevColors[alert.severity] ?? ""}`}>
                            {alert.severity}
                          </span>
                        </td>
                        <td className="px-6 py-3 text-gray-500 dark:text-gray-400 text-xs">{Math.round(alert.confidence * 100)}%</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {/* CVE Table — shown for vulnerability scans (Tenable, Qualys, etc.) */}
          {result.top_cves && result.top_cves.length > 0 && (
            <div className="border border-gray-200 dark:border-gray-800 rounded-xl overflow-hidden" style={{ background: "var(--surface)" }}>
              <div className="px-6 py-4 border-b border-gray-200 dark:border-gray-800">
                <h2 className="font-semibold text-gray-900 dark:text-white">Vulnerabilities Found</h2>
                <p className="text-xs text-gray-500 mt-0.5">Sorted by CVSS score — top {result.top_cves.length} shown</p>
              </div>
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-gray-200 dark:border-gray-800 text-xs text-gray-500 uppercase">
                    <th className="text-left px-6 py-3 font-medium">CVE</th>
                    <th className="text-left px-6 py-3 font-medium">Name</th>
                    <th className="text-left px-6 py-3 font-medium">Host</th>
                    <th className="text-left px-6 py-3 font-medium w-20">CVSS</th>
                    <th className="text-left px-6 py-3 font-medium w-24">Severity</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-gray-100 dark:divide-gray-800">
                  {result.top_cves.map((cve, i) => {
                    const sevColors: Record<string, string> = {
                      critical: "text-red-400 bg-red-600/10 border-red-600/30",
                      high:     "text-orange-400 bg-orange-600/10 border-orange-600/30",
                      medium:   "text-yellow-400 bg-yellow-600/10 border-yellow-600/30",
                      low:      "text-gray-500 dark:text-gray-400 bg-gray-600/10 border-gray-600/30",
                    };
                    const cvssColor =
                      cve.cvss >= 9 ? "text-red-400" :
                      cve.cvss >= 7 ? "text-orange-400" :
                      cve.cvss >= 4 ? "text-yellow-400" : "text-gray-500 dark:text-gray-400";
                    return (
                      <tr key={i} className="hover:bg-gray-100/30 dark:hover:bg-gray-800/30 transition-colors">
                        <td className="px-6 py-3 whitespace-nowrap">
                          <a href={nvdUrl(cve.cve)} target="_blank" rel="noopener noreferrer" className="font-mono text-blue-400 hover:text-blue-300 transition-colors hover:underline underline-offset-2">{cve.cve}</a>
                        </td>
                        <td className="px-6 py-3 text-gray-700 dark:text-gray-300 max-w-xs truncate" title={cve.name}>{cve.name || "—"}</td>
                        <td className="px-6 py-3 text-gray-500 dark:text-gray-400 font-mono text-xs">{cve.host || "—"}</td>
                        <td className="px-6 py-3">
                          <span className={`font-bold ${cvssColor}`}>{cve.cvss > 0 ? cve.cvss.toFixed(1) : "—"}</span>
                        </td>
                        <td className="px-6 py-3">
                          <span className={`text-xs px-2 py-0.5 rounded border font-medium capitalize ${sevColors[cve.severity] ?? ""}`}>
                            {cve.severity}
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {/* Attack Paths */}
          {paths.length > 0 && (
            <div className="border border-gray-200 dark:border-gray-800 rounded-xl" style={{ background: "var(--surface)" }}>
              <div className="px-6 py-4 border-b border-gray-200 dark:border-gray-800 flex items-center justify-between">
                <h2 className="font-semibold text-gray-900 dark:text-white">Attack Paths Discovered</h2>
                <Link
                  href={`/attack-paths?scan=${scan.id}`}
                  className="text-xs text-blue-400 hover:text-blue-300 transition-colors"
                >
                  View in graph →
                </Link>
              </div>
              <div className="divide-y divide-gray-100 dark:divide-gray-800">
                {paths.map((path, i) => {
                  const sevColors: Record<string, string> = {
                    critical: "text-red-400 bg-red-600/10 border-red-600/30",
                    high: "text-orange-400 bg-orange-600/10 border-orange-600/30",
                    medium: "text-yellow-400 bg-yellow-600/10 border-yellow-600/30",
                  };
                  return (
                    <Link
                      key={i}
                      href={`/attack-paths?scan=${scan.id}&path=${i}`}
                      className="px-6 py-4 flex items-start justify-between gap-4 hover:bg-gray-100/30 dark:hover:bg-gray-800/30 transition-colors block"
                    >
                      <div className="flex items-start gap-3 min-w-0">
                        <TrendingUp size={14} className="text-gray-500 flex-shrink-0 mt-0.5" />
                        <div>
                          <div className="text-sm font-medium text-gray-900 dark:text-white mb-1">{path.name}</div>
                          {path.techniques.length > 0 && (
                            <div className="flex flex-wrap gap-1">
                              {path.techniques.map((t) => (
                                <a key={t} href={mitreUrl(t)} target="_blank" rel="noopener noreferrer" onClick={(e) => e.stopPropagation()} className="text-xs bg-white dark:bg-gray-800 text-orange-400 hover:text-orange-300 px-2 py-0.5 rounded font-mono transition-colors hover:underline underline-offset-2">
                                  {t}
                                </a>
                              ))}
                            </div>
                          )}
                        </div>
                      </div>
                      <span className={`text-xs px-2 py-0.5 rounded border font-medium flex-shrink-0 ${sevColors[path.severity] ?? ""}`}>
                        {path.severity}
                      </span>
                    </Link>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
