"use client";
import { useState, useEffect, useRef } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { Plus, Scan, CheckCircle, Clock, XCircle, RefreshCw, Loader2, ChevronRight, ChevronLeft, ChevronsLeft, ChevronsRight, Upload, Trash2, LayoutList, TrendingUp, ChevronsUpDown, ChevronUp, ChevronDown, Calendar, X, GitBranch } from "lucide-react";
import { api, type Scan as ScanType } from "@/lib/api";
import DatePageNav from "@/components/DatePageNav";

const providerColors: Record<string, string> = {
  aws:      "bg-orange-600/20 text-orange-400",
  azure:    "bg-blue-600/20 text-blue-400",
  gcp:      "bg-green-600/20 text-green-400",
  upload:   "bg-purple-600/20 text-purple-400",
  template: "bg-gray-100/40 dark:bg-gray-600/20 text-gray-500 dark:text-gray-400",
};

const PARSER_SLUGS = [
  { value: "", label: "Auto-detect" },
  { value: "defender_endpoint",      label: "Microsoft Defender Endpoint" },
  { value: "crowdstrike",            label: "CrowdStrike Falcon" },
  { value: "sentinelone",            label: "SentinelOne" },
  { value: "carbon_black",           label: "Carbon Black" },
  { value: "sophos",                 label: "Sophos Central" },
  { value: "aws_security_hub",       label: "AWS Security Hub" },
  { value: "cortex_xdr",             label: "Cortex XDR" },
  { value: "prisma_cloud",           label: "Prisma Cloud" },
  { value: "qualys",                 label: "Qualys VM" },
  { value: "tenable",                label: "Tenable / Nessus" },
  { value: "rapid7",                 label: "Rapid7 InsightVM" },
  { value: "defender_vuln",          label: "Defender Vuln. Mgmt" },
  { value: "defender_alerts",        label: "Microsoft Defender Alerts" },
  { value: "crowdstrike_detections", label: "CrowdStrike Detections" },
  { value: "sentinel",               label: "Microsoft Sentinel" },
  { value: "splunk",                 label: "Splunk" },
  { value: "cortex_xdr_alerts",      label: "Cortex XDR Alerts" },
  { value: "active_directory",       label: "Active Directory" },
  { value: "azure_ad",               label: "Azure AD / Entra ID" },
  { value: "okta",                   label: "Okta" },
  { value: "cisco_ise",              label: "Cisco ISE" },
  { value: "google_workspace",       label: "Google Workspace" },
  { value: "chrome_management",      label: "Google Chrome Management" },
  { value: "jamf",                   label: "Jamf Pro" },
  { value: "intune",                 label: "Microsoft Intune" },
  { value: "panorama",               label: "Palo Alto Panorama" },
  { value: "panw_iot",               label: "Palo Alto IoT Security" },
  { value: "fortigate",              label: "FortiGate" },
  { value: "cisco_meraki",           label: "Cisco Meraki" },
  { value: "sonicwall",              label: "SonicWall" },
  { value: "ubiquiti_unifi",         label: "Ubiquiti UniFi" },
  { value: "vpc_flow",               label: "AWS VPC Flow Logs" },
  { value: "azure_nsg_flow",         label: "Azure NSG Flow Logs" },
  { value: "gcp_vpc_flow",           label: "GCP VPC Flow Logs" },
  { value: "defender_network",       label: "Microsoft Defender Network Events" },
  { value: "crowdstrike_network",    label: "CrowdStrike Network Events" },
  { value: "sentinelone_network",    label: "SentinelOne Network Activity" },
  { value: "carbon_black_network",   label: "Carbon Black Network Connections" },
  { value: "cortex_xdr_network",     label: "Cortex XDR Network Events" },
  { value: "windows_event_logon",    label: "Windows Event Log (Logon)" },
  { value: "okta_syslog",            label: "Okta System Log" },
];

const StatusBadge = ({ status }: { status: string }) => {
  const map: Record<string, { icon: React.ReactNode; label: string; cls: string }> = {
    completed: { icon: <CheckCircle size={12} />, label: "Completed", cls: "text-green-400 bg-green-600/10 border-green-600/30" },
    running:   { icon: <Clock size={12} />,       label: "Running",   cls: "text-blue-400 bg-blue-600/10 border-blue-600/30" },
    failed:    { icon: <XCircle size={12} />,     label: "Failed",    cls: "text-red-400 bg-red-600/10 border-red-600/30" },
    pending:   { icon: <RefreshCw size={12} />,   label: "Pending",   cls: "text-gray-500 dark:text-gray-400 bg-gray-600/10 border-gray-600/30" },
  };
  const s = map[status] ?? map.pending;
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs px-2 py-1 rounded border font-medium ${s.cls}`}>
      {s.icon} {s.label}
    </span>
  );
};

function formatDateTime(isoStr: string | null): string {
  if (!isoStr) return "—";
  return new Date(isoStr).toLocaleString("en-US", {
    month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
  });
}

type SortKey = "index" | "name" | "provider" | "status" | "findings" | "sim_date" | "created_at";
type SortDir = "asc" | "desc";

function SortIcon({ col, sortKey, sortDir }: { col: SortKey; sortKey: SortKey; sortDir: SortDir }) {
  if (col !== sortKey) return <ChevronsUpDown size={12} className="text-gray-500 dark:text-gray-600" />;
  return sortDir === "asc"
    ? <ChevronUp size={12} className="text-blue-400" />
    : <ChevronDown size={12} className="text-blue-400" />;
}

function findingsValue(scan: ScanType): number {
  if (!scan.result_summary) return -1;
  const r = scan.result_summary;
  if ((r.connections_found ?? 0) > 0) return r.connections_found ?? 0;
  if ((r.vulnerabilities_found ?? r.vulnerabilities?.total ?? 0) > 0) return r.vulnerabilities_found ?? r.vulnerabilities?.total ?? 0;
  if ((r.alerts_found ?? 0) > 0) return r.alerts_found ?? 0;
  return r.assets_discovered ?? 0;
}

export default function ScansPage() {
  const router = useRouter();
  const [scans, setScans] = useState<ScanType[]>([]);
  const [loading, setLoading] = useState(true);
  const [showNew, setShowNew] = useState(false);

  // Batch upload state
  type UploadStatus = "queued" | "uploading" | "completed" | "failed";
  interface QueuedFile {
    id: string;
    file: File;
    parserSlug: string;
    name: string;
    scanDate?: string;   // parsed from filename, e.g. "2026-08-01"
    status: UploadStatus;
    error?: string;
  }
  const [queue, setQueue] = useState<QueuedFile[]>([]);
  const [isDragging, setIsDragging] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [finalizing, setFinalizing] = useState(false);
  const [finalizeMsg, setFinalizeMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const batchFileInputRef = useRef<HTMLInputElement>(null);

  // Sort state — default: newest created_at first
  const [sortKey, setSortKey] = useState<SortKey>("created_at");
  const [sortDir, setSortDir] = useState<SortDir>("desc");

  // Date navigation state
  const [currentDate, setCurrentDate] = useState("");
  const [availableDates, setAvailableDates] = useState<string[]>([]);

  useEffect(() => {
    api.getScans()
      .then((data) => {
        setScans(data);
        // Derive sorted unique scan_dates
        const dates = [...new Set(
          data.map((s) => s.scan_date).filter((d): d is string => Boolean(d))
        )].sort();
        setAvailableDates(dates);
        // Default to latest date (or ?date= param if present)
        const urlDate = new URLSearchParams(window.location.search).get("date");
        if (urlDate && dates.includes(urlDate)) {
          setCurrentDate(urlDate);
        } else if (dates.length > 0) {
          setCurrentDate(dates[dates.length - 1]);
        }
      })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  function shiftDate(delta: number) {
    const idx = availableDates.indexOf(currentDate);
    if (idx === -1) {
      const next = delta < 0
        ? [...availableDates].reverse().find((d) => d < currentDate)
        : availableDates.find((d) => d > currentDate);
      if (next) setCurrentDate(next);
    } else {
      const newIdx = idx + delta;
      if (newIdx >= 0 && newIdx < availableDates.length) setCurrentDate(availableDates[newIdx]);
    }
  }

  const currentIdx = availableDates.indexOf(currentDate);
  const hasPrev = currentDate
    ? currentIdx > 0 || (currentIdx === -1 && availableDates.some((d) => d < currentDate))
    : false;
  const hasNext = currentDate
    ? currentIdx !== -1 ? currentIdx < availableDates.length - 1 : availableDates.some((d) => d > currentDate)
    : false;

  function guessSlug(filename: string): string {
    const f = filename.toLowerCase();
    if (f.includes("defender") && (f.includes("vuln") || f.includes("vulnerability"))) return "defender_vuln";
    if (f.includes("defender") && f.includes("alert")) return "defender_alerts";
    if (f.includes("defender") && f.includes("network")) return "defender_network";
    if (f.includes("defender")) return "defender_endpoint";
    if (f.includes("tenable") || f.includes("nessus")) return "tenable";
    if (f.includes("qualys")) return "qualys";
    if (f.includes("rapid7") || f.includes("insightvm")) return "rapid7";
    if (f.includes("crowdstrike") && f.includes("detect")) return "crowdstrike_detections";
    if (f.includes("crowdstrike") && f.includes("network")) return "crowdstrike_network";
    if (f.includes("crowdstrike")) return "crowdstrike";
    if (f.includes("sentinelone") && f.includes("network")) return "sentinelone_network";
    if (f.includes("sentinelone") || f.includes("sentinel_one")) return "sentinelone";
    if (f.includes("sentinel")) return "sentinel";
    if (f.includes("meraki")) return "cisco_meraki";
    if (f.includes("fortigate") || f.includes("fortinet")) return "fortigate";
    if (f.includes("panorama")) return "panorama";
    if (f.includes("sonicwall")) return "sonicwall";
    if (f.includes("unifi") || f.includes("ubiquiti")) return "ubiquiti_unifi";
    if (f.includes("active_directory") || f.includes("activedirectory") || f.includes("ad_export") || f.includes("adexport")) return "active_directory";
    if (f.includes("azure_ad") || f.includes("azuread") || f.includes("entra")) return "azure_ad";
    if (f.includes("chrome")) return "chrome_management";
    if (f.includes("intune")) return "intune";
    if (f.includes("jamf")) return "jamf";
    if (f.includes("okta") && f.includes("syslog")) return "okta_syslog";
    if (f.includes("okta")) return "okta";
    if (f.includes("splunk")) return "splunk";
    if (f.includes("carbon_black") || f.includes("carbonblack")) return "carbon_black";
    if (f.includes("cortex")) return "cortex_xdr";
    if (f.includes("sophos")) return "sophos";
    if (f.includes("vpc_flow") || f.includes("vpcflow")) return "vpc_flow";
    if (f.includes("nsg_flow") || f.includes("nsgflow")) return "azure_nsg_flow";
    if (f.includes("gcp") && f.includes("flow")) return "gcp_vpc_flow";
    if (f.includes("windows_event") || f.includes("windowsevent") || f.includes("evtx")) return "windows_event_logon";
    if (f.includes("cisco_ise") || f.includes("ciscoise")) return "cisco_ise";
    if (f.includes("google_workspace") || f.includes("workspace")) return "google_workspace";
    if (f.includes("panw_iot") || f.includes("paloalto_iot")) return "panw_iot";
    if (f.includes("aws") || f.includes("security_hub")) return "aws_security_hub";
    if (f.includes("prisma")) return "prisma_cloud";
    return "";
  }

  function autoName(file: File): string {
    const slug = guessSlug(file.name);
    const label = slug
      ? (PARSER_SLUGS.find((p) => p.value === slug)?.label ?? slug)
      : file.name.replace(/\.(csv|json|txt)$/i, "");
    const today = new Date().toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" });
    return `${label} · ${today}`;
  }

  function parseDateFromFilename(filename: string): string | undefined {
    const m = filename.match(/(\d{4}-\d{2}-\d{2})/);
    return m ? m[1] : undefined;
  }

  function addFiles(files: FileList | File[]) {
    const arr = Array.from(files).filter((f) => /\.(csv|json|txt)$/i.test(f.name));
    if (!arr.length) return;
    setQueue((prev) => [
      ...prev,
      ...arr.map((f) => ({
        id: Math.random().toString(36).slice(2),
        file: f,
        parserSlug: guessSlug(f.name),
        name: autoName(f),
        scanDate: parseDateFromFilename(f.name),
        status: "queued" as const,
      })),
    ]);
  }

  function closeUploadModal() {
    if (uploading) return;
    setShowNew(false);
    setQueue([]);
    setFinalizeMsg(null);
    setIsDragging(false);
  }

  async function uploadAll() {
    const queued = queue.filter((q) => q.status === "queued");
    if (!queued.length) return;
    setUploading(true);
    await Promise.all(queued.map(async (item) => {
      setQueue((prev) => prev.map((q) => q.id === item.id ? { ...q, status: "uploading" } : q));
      try {
        const fd = new FormData();
        fd.append("name", item.name);
        fd.append("file", item.file);
        if (item.parserSlug) fd.append("parser_slug", item.parserSlug);
        if (item.scanDate) fd.append("scan_date", item.scanDate);
        const newScan = await api.uploadScan(fd);
        setScans((prev) => [newScan, ...prev]);
        setQueue((prev) => prev.map((q) => q.id === item.id ? { ...q, status: "completed" } : q));
        // Update available dates if this is a new date
        if (item.scanDate) {
          setAvailableDates((prev) => {
            if (prev.includes(item.scanDate!)) return prev;
            return [...prev, item.scanDate!].sort();
          });
        }
      } catch {
        setQueue((prev) => prev.map((q) => q.id === item.id ? { ...q, status: "failed", error: "Upload failed — check file format" } : q));
      }
    }));
    setUploading(false);
  }

  async function handleFinalize() {
    setFinalizing(true);
    setFinalizeMsg(null);
    try {
      // Use the scan date from uploaded files; fall back to today
      const uploadedDates = queue
        .filter((q) => q.status === "completed" && q.scanDate)
        .map((q) => q.scanDate!);
      const targetDate = uploadedDates.length > 0
        ? [...uploadedDates].sort().at(-1)!
        : new Date().toISOString().split("T")[0];
      await api.recalculateSnapshot(targetDate);
      // Navigate the scans table to show the uploaded date
      setCurrentDate(targetDate);
      setFinalizeMsg({ ok: true, text: `Attack paths calculated for ${targetDate} — results shown below.` });
    } catch {
      setFinalizeMsg({ ok: false, text: "Calculation failed. Try again from the filter bar." });
    } finally {
      setFinalizing(false);
    }
  }

  function handleSort(col: SortKey) {
    if (sortKey === col) {
      setSortDir((d) => (d === "asc" ? "desc" : "asc"));
    } else {
      setSortKey(col);
      setSortDir("asc");
    }
  }

  const [filterParser, setFilterParser] = useState("");
  const [recalculating, setRecalculating] = useState(false);
  const [recalcMsg, setRecalcMsg] = useState<{ ok: boolean; text: string } | null>(null);

  async function handleRecalculate() {
    if (!currentDate) return;
    setRecalculating(true);
    setRecalcMsg(null);
    try {
      await api.recalculateSnapshot(currentDate);
      setRecalcMsg({ ok: true, text: `Attack paths recalculated for ${currentDate}` });
    } catch {
      setRecalcMsg({ ok: false, text: "Recalculate failed." });
    } finally {
      setRecalculating(false);
    }
  }

  const completed = scans.filter((s) => s.status === "completed");
  const failed = scans.filter((s) => s.status === "failed");
  const latestRisk = completed
    .map((s) => s.result_summary?.risk_score ?? 0)
    .reduce((max, v) => Math.max(max, v), 0);

  const presentParsers = PARSER_SLUGS.filter(
    (p) => p.value && scans.some((s) => s.config?.parser === p.value)
  );

  const filteredScans = scans.filter((s) => {
    if (filterParser && s.config?.parser !== filterParser) return false;
    if (currentDate && s.scan_date !== currentDate) return false;
    return true;
  });

  // Apply sort — "index" sorts by original API order (index in filteredScans)
  const sortedScans = [...filteredScans].sort((a, b) => {
    let cmp = 0;
    switch (sortKey) {
      case "index":
        cmp = filteredScans.indexOf(a) - filteredScans.indexOf(b);
        break;
      case "name":
        cmp = (a.name ?? "").localeCompare(b.name ?? "");
        break;
      case "provider":
        cmp = (a.provider ?? "").localeCompare(b.provider ?? "");
        break;
      case "status":
        cmp = (a.status ?? "").localeCompare(b.status ?? "");
        break;
      case "findings":
        cmp = findingsValue(a) - findingsValue(b);
        break;
      case "sim_date":
        cmp = (a.scan_date ?? "").localeCompare(b.scan_date ?? "");
        break;
      case "created_at":
        cmp = (a.created_at ?? "").localeCompare(b.created_at ?? "");
        break;
    }
    return sortDir === "asc" ? cmp : -cmp;
  });

  const summaryStats = [
    {
      label: "Total Scans",
      value: loading ? "—" : String(scans.length),
      icon: LayoutList,
      color: "text-gray-700 dark:text-gray-300",
      bg: "bg-gray-600/10",
      href: null,
    },
    {
      label: "Completed",
      value: loading ? "—" : String(completed.length),
      icon: CheckCircle,
      color: "text-green-400",
      bg: "bg-green-600/10",
      href: "/inventory",
    },
    {
      label: "Failed",
      value: loading ? "—" : String(failed.length),
      icon: XCircle,
      color: failed.length > 0 ? "text-red-400" : "text-gray-500",
      bg: failed.length > 0 ? "bg-red-600/10" : "bg-gray-600/10",
      href: null,
    },
    {
      label: "Latest Risk Score",
      value: loading ? "—" : latestRisk.toFixed(1),
      icon: TrendingUp,
      color: latestRisk >= 8 ? "text-red-400" : latestRisk >= 5 ? "text-orange-400" : latestRisk >= 3 ? "text-yellow-400" : "text-green-400",
      bg: "bg-red-600/10",
      href: "/attack-paths",
    },
  ];

  function ThCol({ col, label, className = "" }: { col: SortKey; label: string; className?: string }) {
    return (
      <th
        className={`text-left px-5 py-3 font-medium cursor-pointer select-none hover:text-gray-700 dark:hover:text-gray-300 transition-colors ${className}`}
        onClick={() => handleSort(col)}
      >
        <span className="inline-flex items-center gap-1.5">
          {label}
          <SortIcon col={col} sortKey={sortKey} sortDir={sortDir} />
        </span>
      </th>
    );
  }

  return (
    <div>
      <div className="flex items-center justify-between mb-4">
        <div>
          <h1 className="text-2xl font-bold text-gray-900 dark:text-white mb-1">Scans</h1>
          <p className="text-gray-500 dark:text-gray-400 text-sm">Import security data from Defender, CrowdStrike, Tenable, and 40+ other tools to build your attack graph.</p>
        </div>
        <button
          onClick={() => setShowNew(true)}
          className="flex items-center gap-2 bg-blue-600 hover:bg-blue-500 text-white px-4 py-2 rounded-lg text-sm font-medium transition-colors"
        >
          <Upload size={16} /> Upload Files
        </button>
      </div>
      <DatePageNav date={currentDate} />

      {/* Summary stats */}
      <div className="grid grid-cols-4 gap-4 mb-6">
        {summaryStats.map(({ label, value, icon: Icon, color, bg, href }) => {
          const card = (
            <div
              className={`rounded-xl border border-gray-200 dark:border-gray-800 p-4 ${href ? "hover:border-gray-600 hover:bg-gray-100/30 dark:hover:bg-gray-800/30 transition-colors cursor-pointer" : ""}`}
              style={{ background: "var(--surface)" }}
            >
              <div className="flex items-center gap-3 mb-2">
                <div className={`p-2 rounded-lg ${bg}`}>
                  <Icon size={18} className={color} />
                </div>
                <span className="text-gray-500 dark:text-gray-400 text-sm">{label}</span>
              </div>
              <p className={`text-3xl font-bold ${color}`}>{value}</p>
            </div>
          );
          return href ? (
            <Link key={label} href={href}>{card}</Link>
          ) : (
            <div key={label}>{card}</div>
          );
        })}
      </div>

      {/* Batch Upload Modal */}
      {showNew && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm">
          <div
            className="border border-gray-200 dark:border-gray-800 rounded-xl w-full max-w-2xl max-h-[90vh] flex flex-col"
            style={{ background: "var(--surface)" }}
          >
            {/* Header */}
            <div className="flex items-center justify-between px-6 py-4 border-b border-gray-200 dark:border-gray-800">
              <div>
                <h2 className="text-base font-bold text-gray-900 dark:text-white">Upload Security Exports</h2>
                <p className="text-xs text-gray-500 mt-0.5">Drop exports from Defender, Tenable, Meraki, AD, and any other tool. Tool is auto-detected from file content.</p>
              </div>
              <button onClick={closeUploadModal} className="text-gray-400 hover:text-gray-700 dark:hover:text-gray-200 text-xl leading-none ml-4">×</button>
            </div>

            {/* Drop zone */}
            <div className="px-6 pt-5">
              <div
                onDragOver={(e) => { e.preventDefault(); setIsDragging(true); }}
                onDragLeave={() => setIsDragging(false)}
                onDrop={(e) => { e.preventDefault(); setIsDragging(false); addFiles(e.dataTransfer.files); }}
                onClick={() => batchFileInputRef.current?.click()}
                className={`w-full rounded-xl border-2 border-dashed py-8 flex flex-col items-center justify-center gap-2 cursor-pointer transition-colors ${
                  isDragging
                    ? "border-blue-500 bg-blue-500/5"
                    : "border-gray-300 dark:border-gray-700 hover:border-gray-400 dark:hover:border-gray-500 bg-gray-50 dark:bg-gray-900/50"
                }`}
              >
                <Upload size={24} className="text-gray-400" />
                <p className="text-sm text-gray-600 dark:text-gray-400 font-medium">
                  {isDragging ? "Drop files here" : "Drag & drop files, or click to browse"}
                </p>
                <p className="text-xs text-gray-400">CSV or JSON · multiple files supported</p>
              </div>
              <input
                ref={batchFileInputRef}
                type="file"
                accept=".csv,.json"
                multiple
                className="hidden"
                onChange={(e) => { if (e.target.files) addFiles(e.target.files); e.target.value = ""; }}
              />
            </div>

            {/* Queue list */}
            {queue.length > 0 && (
              <div className="flex-1 overflow-y-auto px-6 mt-4 space-y-2 min-h-0">
                {queue.map((item) => (
                  <div key={item.id} className="flex items-center gap-3 rounded-lg border border-gray-200 dark:border-gray-800 px-3 py-2.5 bg-gray-50 dark:bg-gray-900/40">
                    {/* Status indicator */}
                    <div className="flex-shrink-0 w-5 h-5 flex items-center justify-center">
                      {item.status === "queued"    && <div className="w-2 h-2 rounded-full bg-gray-400" />}
                      {item.status === "uploading" && <Loader2 size={14} className="animate-spin text-blue-400" />}
                      {item.status === "completed" && <CheckCircle size={14} className="text-green-400" />}
                      {item.status === "failed"    && <XCircle size={14} className="text-red-400" />}
                    </div>

                    {/* Name + filename */}
                    <div className="flex-1 min-w-0">
                      <div className="text-sm font-medium text-gray-900 dark:text-white truncate">{item.name}</div>
                      <div className="text-xs text-gray-400 truncate">{item.file.name}</div>
                      {item.error && <div className="text-xs text-red-400 mt-0.5">{item.error}</div>}
                    </div>

                    {/* Tool override */}
                    <select
                      value={item.parserSlug}
                      disabled={item.status !== "queued"}
                      onChange={(e) => setQueue((prev) => prev.map((q) => q.id === item.id ? { ...q, parserSlug: e.target.value } : q))}
                      className="text-xs px-2 py-1 rounded border border-gray-300 dark:border-gray-700 bg-white dark:bg-gray-900 text-gray-700 dark:text-gray-300 focus:outline-none disabled:opacity-50 max-w-[180px]"
                    >
                      {PARSER_SLUGS.map((s) => (
                        <option key={s.value} value={s.value}>{s.label}</option>
                      ))}
                    </select>

                    {/* Remove */}
                    {item.status === "queued" && (
                      <button
                        onClick={() => setQueue((prev) => prev.filter((q) => q.id !== item.id))}
                        className="text-gray-400 hover:text-red-400 transition-colors flex-shrink-0"
                      >
                        <X size={14} />
                      </button>
                    )}
                  </div>
                ))}
              </div>
            )}

            {/* Footer */}
            <div className="px-6 py-4 border-t border-gray-200 dark:border-gray-800 mt-4 space-y-3">
              {/* Finalize message */}
              {finalizeMsg && (
                <p className={`text-sm ${finalizeMsg.ok ? "text-green-400" : "text-red-400"}`}>{finalizeMsg.text}</p>
              )}

              {/* Calculate Attack Paths — shown after all uploads complete */}
              {queue.length > 0 && queue.every((q) => q.status === "completed" || q.status === "failed") && (
                <button
                  onClick={handleFinalize}
                  disabled={finalizing}
                  className="w-full flex items-center justify-center gap-2 py-2.5 rounded-lg bg-green-600 hover:bg-green-500 disabled:opacity-50 text-white text-sm font-medium transition-colors"
                >
                  {finalizing ? <Loader2 size={14} className="animate-spin" /> : <GitBranch size={14} />}
                  {finalizing ? "Calculating…" : "Calculate Attack Paths"}
                </button>
              )}

              <div className="flex gap-3">
                <button
                  onClick={closeUploadModal}
                  disabled={uploading}
                  className="flex-1 py-2.5 rounded-lg border border-gray-300 dark:border-gray-700 text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white text-sm font-medium transition-colors disabled:opacity-50"
                >
                  {queue.every((q) => q.status === "completed" || q.status === "failed") && queue.length > 0 ? "Close" : "Cancel"}
                </button>
                {queue.some((q) => q.status === "queued") && (
                  <button
                    onClick={uploadAll}
                    disabled={uploading || queue.filter((q) => q.status === "queued").length === 0}
                    className="flex-1 py-2.5 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-sm font-medium transition-colors"
                  >
                    {uploading
                      ? `Uploading ${queue.filter((q) => q.status === "uploading").length} of ${queue.filter((q) => q.status === "uploading" || q.status === "queued").length}…`
                      : `Upload ${queue.filter((q) => q.status === "queued").length} file${queue.filter((q) => q.status === "queued").length !== 1 ? "s" : ""}`
                    }
                  </button>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Filter bar */}
      <div className="flex items-center gap-3 mb-4 flex-wrap">
        <select
          value={filterParser}
          onChange={(e) => setFilterParser(e.target.value)}
          className="px-3 py-2 rounded-lg border border-gray-300 dark:border-gray-700 bg-gray-50 dark:bg-gray-900 text-sm text-gray-900 dark:text-white focus:outline-none focus:border-blue-600"
        >
          <option value="">All tools</option>
          {presentParsers.map((p) => (
            <option key={p.value} value={p.value}>{p.label}</option>
          ))}
        </select>
        {filterParser && (
          <button onClick={() => setFilterParser("")} className="text-xs text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white transition-colors">
            Clear filter
          </button>
        )}

        {/* Date navigation */}
        <div className="flex items-center gap-1.5 ml-auto">
          <button
            onClick={() => availableDates.length > 0 && setCurrentDate(availableDates[0])}
            disabled={!hasPrev}
            title="Earliest date"
            className="p-1.5 rounded-lg border border-gray-300 dark:border-gray-700 text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:border-gray-500 transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
          >
            <ChevronsLeft size={14} />
          </button>
          <button
            onClick={() => shiftDate(-1)}
            disabled={!hasPrev}
            title="Previous date"
            className="p-1.5 rounded-lg border border-gray-300 dark:border-gray-700 text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:border-gray-500 transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
          >
            <ChevronLeft size={14} />
          </button>
          <div className="flex items-center gap-1.5 px-1">
            <Calendar size={14} className="text-gray-500 flex-shrink-0" />
            <input
              type="date"
              value={currentDate}
              onChange={(e) => setCurrentDate(e.target.value)}
              className="px-2 py-1.5 bg-gray-50 dark:bg-gray-900 border border-gray-300 dark:border-gray-700 rounded-lg text-sm text-gray-900 dark:text-white focus:outline-none focus:border-blue-500"
            />
          </div>
          <button
            onClick={() => shiftDate(1)}
            disabled={!hasNext}
            title="Next date"
            className="p-1.5 rounded-lg border border-gray-300 dark:border-gray-700 text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:border-gray-500 transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
          >
            <ChevronRight size={14} />
          </button>
          <button
            onClick={() => availableDates.length > 0 && setCurrentDate(availableDates[availableDates.length - 1])}
            disabled={!hasNext}
            title="Latest date"
            className="p-1.5 rounded-lg border border-gray-300 dark:border-gray-700 text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:border-gray-500 transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
          >
            <ChevronsRight size={14} />
          </button>
          {currentDate && (
            <button
              onClick={() => setCurrentDate("")}
              title="Show all dates"
              className="text-gray-400 hover:text-gray-600 dark:hover:text-gray-200 transition-colors"
            >
              <X size={14} />
            </button>
          )}
          {currentDate && filteredScans.some((s) => s.status === "completed") && (
            <button
              onClick={handleRecalculate}
              disabled={recalculating}
              title={`Recalculate attack paths for ${currentDate}`}
              className="flex items-center gap-1.5 ml-1 px-2.5 py-1.5 rounded-lg border border-blue-600/40 bg-blue-600/10 text-blue-400 hover:bg-blue-600/20 disabled:opacity-50 disabled:cursor-not-allowed text-xs font-medium transition-colors"
            >
              {recalculating
                ? <Loader2 size={12} className="animate-spin" />
                : <GitBranch size={12} />
              }
              Recalculate Attack Paths
            </button>
          )}
          {recalcMsg && (
            <span className={`text-xs ml-1 ${recalcMsg.ok ? "text-green-400" : "text-red-400"}`}>
              {recalcMsg.text}
            </span>
          )}
          <span className={`text-xs font-semibold px-2 py-0.5 rounded-full border ml-1 ${
            filteredScans.length > 0
              ? "text-blue-400 bg-blue-600/10 border-blue-600/30"
              : "text-gray-500 bg-gray-600/10 border-gray-600/30"
          }`}>
            {filteredScans.length} scan{filteredScans.length !== 1 ? "s" : ""}
          </span>
        </div>
      </div>

      {/* Scans Table */}
      <div className="border border-gray-200 dark:border-gray-800 rounded-xl overflow-hidden" style={{ background: "var(--surface)" }}>
        <table className="w-full">
          <thead>
            <tr className="border-b border-gray-200 dark:border-gray-800 text-xs text-gray-500 uppercase">
              <ThCol col="index"      label="#"         className="w-14 text-center" />
              <ThCol col="name"       label="Name" />
              <ThCol col="provider"   label="Provider" />
              <ThCol col="status"     label="Status" />
              <ThCol col="findings"   label="Findings" />
              <ThCol col="sim_date"   label="Sim Date" />
              <ThCol col="created_at" label="Created" />
              <th className="px-5 py-3" />
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-100 dark:divide-gray-800">
            {loading ? (
              <tr>
                <td colSpan={8} className="px-5 py-10 text-center text-gray-500 text-sm">Loading scans...</td>
              </tr>
            ) : sortedScans.length === 0 ? (
              <tr>
                <td colSpan={8} className="px-5 py-10 text-center text-gray-500 text-sm">
                  {filterParser ? "No scans match this filter." : <><button onClick={() => setShowNew(true)} className="text-blue-400 hover:text-blue-300">Create your first scan</button></>}
                </td>
              </tr>
            ) : (
              sortedScans.map((scan, i) => (
                <tr
                  key={scan.id}
                  className="group hover:bg-gray-100/30 dark:hover:bg-gray-800/30 transition-colors cursor-pointer"
                  onClick={() => router.push(`/scans/${scan.id}`)}
                >
                  {/* # index */}
                  <td className="px-5 py-4 text-center text-xs text-gray-500 dark:text-gray-600 tabular-nums w-14">
                    {i + 1}
                  </td>
                  {/* Name */}
                  <td className="px-5 py-4">
                    <div className="flex items-center gap-2">
                      <Scan size={14} className="text-gray-500 shrink-0" />
                      <span className="text-sm font-medium text-gray-900 dark:text-white">{scan.name}</span>
                    </div>
                  </td>
                  {/* Provider */}
                  <td className="px-5 py-4">
                    <span className={`text-xs px-2 py-1 rounded font-semibold uppercase ${providerColors[scan.provider] ?? ""}`}>
                      {scan.provider}
                    </span>
                  </td>
                  {/* Status */}
                  <td className="px-5 py-4">
                    <StatusBadge status={scan.status} />
                  </td>
                  {/* Findings */}
                  <td className="px-5 py-4">
                    {scan.status === "completed" ? (() => {
                      const r = scan.result_summary;
                      const connections = r.connections_found ?? 0;
                      const vulnTotal = r.vulnerabilities_found ?? r.vulnerabilities?.total ?? 0;
                      const vulnCritical = r.vulnerabilities?.critical ?? 0;
                      const alerts = r.alerts_found ?? 0;
                      const alertCritical = r.alert_severity_breakdown?.critical ?? 0;
                      const assets = r.assets_discovered ?? 0;
                      if (connections > 0) return <span className="text-sm text-gray-900 dark:text-white">{connections} connections</span>;
                      if (vulnTotal > 0) return (
                        <div className="flex items-center gap-3 text-sm">
                          <span className="text-gray-900 dark:text-white">{vulnTotal} vulns</span>
                          {vulnCritical > 0 && <span className="text-red-400">{vulnCritical} critical</span>}
                        </div>
                      );
                      if (alerts > 0) return (
                        <div className="flex items-center gap-3 text-sm">
                          <span className="text-gray-900 dark:text-white">{alerts} alerts</span>
                          {alertCritical > 0 && <span className="text-red-400">{alertCritical} critical</span>}
                        </div>
                      );
                      if (assets > 0) return <span className="text-sm text-gray-900 dark:text-white">{assets} assets</span>;
                      return <span className="text-gray-500 text-sm">—</span>;
                    })() : (
                      <span className="text-gray-500 text-sm">—</span>
                    )}
                  </td>
                  {/* Sim Date */}
                  <td className="px-5 py-4 text-sm tabular-nums">
                    {scan.scan_date
                      ? <span className="text-blue-300">{scan.scan_date}</span>
                      : <span className="text-gray-500 dark:text-gray-600">—</span>}
                  </td>
                  {/* Created */}
                  <td className="px-5 py-4 text-sm text-gray-500 dark:text-gray-400 tabular-nums">
                    {formatDateTime(scan.created_at)}
                  </td>
                  {/* Actions */}
                  <td className="px-5 py-4">
                    <div className="flex items-center justify-end gap-2">
                      <button
                        onClick={async (e) => {
                          e.stopPropagation();
                          if (!confirm(`Delete "${scan.name}"? This cannot be undone.`)) return;
                          await api.deleteScan(scan.id).catch(() => {});
                          setScans((prev) => prev.filter((s) => s.id !== scan.id));
                        }}
                        className="opacity-0 group-hover:opacity-100 p-1 rounded text-gray-500 dark:text-gray-600 hover:text-red-400 transition-all"
                        title="Delete scan"
                      >
                        <Trash2 size={14} />
                      </button>
                      <span className="text-gray-500 group-hover:text-gray-900 dark:hover:text-white transition-colors">
                        <ChevronRight size={16} />
                      </span>
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
