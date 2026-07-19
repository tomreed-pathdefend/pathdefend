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

  // Upload scan state
  const [uploadName, setUploadName] = useState("");
  const [parserSlug, setParserSlug] = useState("");
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState("");
  const fileInputRef = useRef<HTMLInputElement>(null);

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

  function closeModal() {
    setShowNew(false);
    setUploadError("");
    setUploadName("");
    setUploadFile(null);
    setParserSlug("");
  }

  async function handleUploadScan() {
    if (!uploadName.trim() || !uploadFile) return;
    setUploading(true);
    setUploadError("");
    try {
      const fd = new FormData();
      fd.append("name", uploadName.trim());
      fd.append("file", uploadFile);
      if (parserSlug) fd.append("parser_slug", parserSlug);
      const newScan = await api.uploadScan(fd);
      setScans((prev) => [newScan, ...prev]);
      closeModal();
    } catch {
      setUploadError("Failed to process file. Check format or select tool manually.");
    } finally {
      setUploading(false);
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
          <Plus size={16} /> New Scan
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

      {/* New Scan Modal */}
      {showNew && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm">
          <div className="border border-gray-200 dark:border-gray-800 rounded-xl p-8 w-full max-w-md" style={{ background: "var(--surface)" }}>
            <h2 className="text-lg font-bold text-gray-900 dark:text-white mb-5">New Scan</h2>
            <div className="space-y-5">
              <div>
                <label className="block text-sm text-gray-500 dark:text-gray-400 mb-1.5">Scan Name</label>
                <input
                  type="text"
                  value={uploadName}
                  onChange={(e) => setUploadName(e.target.value)}
                  placeholder="e.g. Defender Export — June 2026"
                  className="w-full px-4 py-2.5 rounded-lg border border-gray-300 dark:border-gray-700 bg-gray-50 dark:bg-gray-900 text-gray-900 dark:text-white placeholder-gray-600 focus:outline-none focus:border-blue-600 text-sm"
                />
              </div>
              <div>
                <label className="block text-sm text-gray-500 dark:text-gray-400 mb-1.5">File</label>
                <div
                  onClick={() => fileInputRef.current?.click()}
                  className="w-full px-4 py-4 rounded-lg border border-dashed border-gray-300 dark:border-gray-700 bg-gray-50 dark:bg-gray-900 text-sm text-center cursor-pointer hover:border-gray-500 transition-colors"
                >
                  {uploadFile ? (
                    <span className="text-gray-900 dark:text-white">{uploadFile.name}</span>
                  ) : (
                    <span className="text-gray-500 flex items-center justify-center gap-2">
                      <Upload size={14} /> Click to select CSV or JSON file
                    </span>
                  )}
                </div>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".csv,.json"
                  className="hidden"
                  onChange={(e) => setUploadFile(e.target.files?.[0] ?? null)}
                />
              </div>
              <div>
                <label className="block text-sm text-gray-500 dark:text-gray-400 mb-1.5">Security Tool <span className="text-gray-500 dark:text-gray-600">(auto-detect if blank)</span></label>
                <select
                  value={parserSlug}
                  onChange={(e) => setParserSlug(e.target.value)}
                  className="w-full px-4 py-2.5 rounded-lg border border-gray-300 dark:border-gray-700 bg-gray-50 dark:bg-gray-900 text-gray-900 dark:text-white focus:outline-none focus:border-blue-600 text-sm"
                >
                  {PARSER_SLUGS.map((s) => (
                    <option key={s.value} value={s.value}>{s.label}</option>
                  ))}
                </select>
              </div>
              {uploadError && <p className="text-red-400 text-sm">{uploadError}</p>}
              <div className="flex gap-3 pt-2">
                <button
                  onClick={closeModal}
                  className="flex-1 py-2.5 rounded-lg border border-gray-300 dark:border-gray-700 text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white text-sm font-medium transition-colors"
                >
                  Cancel
                </button>
                <button
                  onClick={handleUploadScan}
                  disabled={uploading || !uploadName.trim() || !uploadFile}
                  className="flex-1 py-2.5 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-sm font-medium transition-colors"
                >
                  {uploading ? "Processing..." : "Start Scan"}
                </button>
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
