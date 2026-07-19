"use client";
import { useEffect, useState } from "react";
import { Shield, Server, Monitor, Globe, Search, RefreshCw, ChevronLeft, ChevronRight, ChevronsLeft, ChevronsRight, Calendar, X, FileText } from "lucide-react";
import { api, type TenantAsset, type Scan } from "@/lib/api";
import RawFileModal from "@/components/RawFileModal";
import DatePageNav from "@/components/DatePageNav";

const severityBadge = (severity: string | null) => {
  const styles: Record<string, string> = {
    critical: "bg-red-600/20 text-red-400 border border-red-600/30",
    high:     "bg-orange-600/20 text-orange-400 border border-orange-600/30",
    medium:   "bg-yellow-600/20 text-yellow-400 border border-yellow-600/30",
    low:      "bg-blue-600/20 text-blue-400 border border-blue-600/30",
    info:     "bg-gray-100/40 dark:bg-gray-600/20 text-gray-500 dark:text-gray-400 border border-gray-600/30",
  };
  const s = (severity || "").toLowerCase();
  return (
    <span className={`text-xs px-2 py-0.5 rounded font-medium ${styles[s] ?? "bg-gray-100/40 dark:bg-gray-600/20 text-gray-500 dark:text-gray-400"}`}>
      {severity || "—"}
    </span>
  );
};

export default function InventoryPage() {
  const [assets, setAssets] = useState<TenantAsset[]>([]);
  const [byType, setByType] = useState<Record<string, number>>({});
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState("");
  const [typeFilter, setTypeFilter] = useState("");
  const [internetFacingFilter, setInternetFacingFilter] = useState<boolean | null>(null);
  const [currentDate, setCurrentDate] = useState("");
  const [availableDates, setAvailableDates] = useState<string[]>([]);
  const [showSourceScans, setShowSourceScans] = useState(false);
  const [scansForDate, setScansForDate] = useState<Scan[]>([]);
  const [scansLoading, setScansLoading] = useState(false);
  const [rawScan, setRawScan] = useState<Scan | null>(null);
  const [rawContent, setRawContent] = useState<string | null>(null);
  const [rawError, setRawError] = useState("");
  const [rawLoading, setRawLoading] = useState(false);

  // Load available dates, default to latest (or ?date= param if present)
  useEffect(() => {
    api.getAssetAvailableDates()
      .then((dates) => {
        const sorted = [...dates].sort();
        setAvailableDates(sorted);
        const urlDate = new URLSearchParams(window.location.search).get("date");
        if (urlDate) {
          setCurrentDate(urlDate);
        } else if (sorted.length > 0) {
          setCurrentDate(sorted[sorted.length - 1]);
        }
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    setLoading(true);
    api.getAssets({
      type: typeFilter || undefined,
      internet_facing: internetFacingFilter ?? undefined,
      date_from: currentDate || undefined,
      date_to: currentDate || undefined,
    })
      .then((data) => {
        setAssets(data.items);
        setByType(data.by_type);
        setTotal(data.total);
      })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, [typeFilter, internetFacingFilter, currentDate]);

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

  const filtered = search
    ? assets.filter((a) =>
        (a.display_name || "").toLowerCase().includes(search.toLowerCase()) ||
        (a.ip_address || "").includes(search) ||
        (a.raw_id || "").toLowerCase().includes(search.toLowerCase())
      )
    : assets;

  const ifCount = assets.filter((a) => a.is_internet_facing).length;

  async function openSourceScans() {
    setShowSourceScans(true);
    setScansLoading(true);
    try {
      const all = await api.getScans();
      setScansForDate(currentDate ? all.filter((s) => s.scan_date === currentDate) : all);
    } catch {}
    finally { setScansLoading(false); }
  }

  async function viewRaw(scan: Scan) {
    setRawScan(scan);
    setRawContent(null);
    setRawError("");
    setRawLoading(true);
    try {
      const text = await api.getScanRaw(scan.id);
      setRawContent(text);
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : String(e);
      setRawError(msg === "404" ? "Raw file not available for this scan." : "Failed to load raw file.");
    } finally {
      setRawLoading(false);
    }
  }

  return (
    <div>
      {/* Raw file content modal */}
      {rawContent !== null && rawScan && (
        <RawFileModal
          content={rawContent}
          filename={rawScan.config?.filename ?? "raw_scan.txt"}
          parser={rawScan.config?.parser ?? rawScan.provider}
          onClose={() => { setRawContent(null); setRawError(""); }}
        />
      )}

      {/* Source scans modal */}
      {showSourceScans && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-4">
          <div className="border border-gray-200 dark:border-gray-800 rounded-xl w-full max-w-xl max-h-[80vh] flex flex-col" style={{ background: "var(--surface)" }}>
            <div className="flex items-center justify-between px-5 py-4 border-b border-gray-200 dark:border-gray-800 flex-shrink-0">
              <div>
                <div className="font-semibold text-gray-900 dark:text-white text-sm">Source Scans</div>
                <div className="text-xs text-gray-500 dark:text-gray-400">{currentDate ? `Scans for ${currentDate}` : "All scans"}</div>
              </div>
              <button onClick={() => { setShowSourceScans(false); setRawScan(null); setRawContent(null); setRawError(""); }} className="text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white p-1">
                <X size={16} />
              </button>
            </div>
            <div className="flex-1 overflow-auto divide-y divide-gray-100 dark:divide-gray-800">
              {scansLoading ? (
                <div className="px-5 py-8 text-center text-gray-500 text-sm">Loading…</div>
              ) : scansForDate.length === 0 ? (
                <div className="px-5 py-8 text-center text-gray-500 text-sm">No scans found for this date.</div>
              ) : (
                scansForDate.map((s) => (
                  <div key={s.id} className="px-5 py-3 flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <div className="text-sm font-medium text-gray-900 dark:text-white truncate">{s.name}</div>
                      <div className="text-xs text-gray-500 dark:text-gray-400">{s.provider} · {s.scan_date ?? "—"}</div>
                    </div>
                    <button
                      onClick={() => viewRaw(s)}
                      disabled={rawLoading && rawScan?.id === s.id}
                      className="flex-shrink-0 flex items-center gap-1.5 text-xs text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white border border-gray-300 dark:border-gray-700 px-2.5 py-1.5 rounded-lg transition-colors disabled:opacity-50"
                    >
                      <FileText size={12} />
                      {rawLoading && rawScan?.id === s.id ? "Loading…" : "View raw file"}
                    </button>
                  </div>
                ))
              )}
            </div>
            {rawError && (
              <div className="px-5 py-3 border-t border-gray-200 dark:border-gray-800 text-xs text-red-400">{rawError}</div>
            )}
          </div>
        </div>
      )}

      <div className="mb-4 flex items-start justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-900 dark:text-white mb-1">Inventory</h1>
          <p className="text-gray-500 dark:text-gray-400 text-sm">All assets discovered across your security tool uploads.</p>
        </div>
        <button
          onClick={openSourceScans}
          className="flex items-center gap-1.5 text-sm text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white border border-gray-300 dark:border-gray-700 px-3 py-1.5 rounded-lg transition-colors"
        >
          <FileText size={14} /> Source Scans
        </button>
      </div>
      <DatePageNav date={currentDate} />

      {/* Stats bar */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
        <div className="border border-gray-200 dark:border-gray-800 rounded-xl p-4" style={{ background: "var(--surface)" }}>
          <div className="flex items-center gap-2 mb-1">
            <Shield size={16} className="text-green-400" />
            <span className="text-sm text-gray-500 dark:text-gray-400">Total Assets</span>
          </div>
          <div className="text-2xl font-bold text-gray-900 dark:text-white">{loading ? "—" : total}</div>
        </div>
        <div className="border border-gray-200 dark:border-gray-800 rounded-xl p-4" style={{ background: "var(--surface)" }}>
          <div className="flex items-center gap-2 mb-1">
            <Server size={16} className="text-blue-400" />
            <span className="text-sm text-gray-500 dark:text-gray-400">Servers</span>
          </div>
          <div className="text-2xl font-bold text-gray-900 dark:text-white">{loading ? "—" : (byType["Server"] ?? 0)}</div>
        </div>
        <div className="border border-gray-200 dark:border-gray-800 rounded-xl p-4" style={{ background: "var(--surface)" }}>
          <div className="flex items-center gap-2 mb-1">
            <Monitor size={16} className="text-purple-400" />
            <span className="text-sm text-gray-500 dark:text-gray-400">Endpoints</span>
          </div>
          <div className="text-2xl font-bold text-gray-900 dark:text-white">{loading ? "—" : (byType["Endpoint"] ?? 0)}</div>
        </div>
        <div className="border border-gray-200 dark:border-gray-800 rounded-xl p-4" style={{ background: "var(--surface)" }}>
          <div className="flex items-center gap-2 mb-1">
            <Globe size={16} className="text-red-400" />
            <span className="text-sm text-gray-500 dark:text-gray-400">Internet-Facing</span>
          </div>
          <div className="text-2xl font-bold text-gray-900 dark:text-white">{loading ? "—" : ifCount}</div>
        </div>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap gap-3 mb-4">
        <div className="relative flex-1 min-w-48">
          <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-500" />
          <input
            className="w-full pl-8 pr-3 py-2 bg-gray-50 dark:bg-gray-900 border border-gray-300 dark:border-gray-700 rounded-lg text-sm text-gray-900 dark:text-white placeholder-gray-500 focus:outline-none focus:border-blue-500"
            placeholder="Search by name, IP, or ID…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        <select
          className="px-3 py-2 bg-gray-50 dark:bg-gray-900 border border-gray-300 dark:border-gray-700 rounded-lg text-sm text-gray-900 dark:text-white focus:outline-none focus:border-blue-500"
          value={typeFilter}
          onChange={(e) => setTypeFilter(e.target.value)}
        >
          <option value="">All Types</option>
          <option value="Server">Server</option>
          <option value="Endpoint">Endpoint</option>
          <option value="Identity">Identity</option>
          <option value="Cloud">Cloud</option>
          <option value="Database">Database</option>
        </select>
        <select
          className="px-3 py-2 bg-gray-50 dark:bg-gray-900 border border-gray-300 dark:border-gray-700 rounded-lg text-sm text-gray-900 dark:text-white focus:outline-none focus:border-blue-500"
          value={internetFacingFilter === null ? "" : String(internetFacingFilter)}
          onChange={(e) => setInternetFacingFilter(e.target.value === "" ? null : e.target.value === "true")}
        >
          <option value="">All Exposure</option>
          <option value="true">Internet-Facing</option>
          <option value="false">Internal Only</option>
        </select>

        {/* Date navigation */}
        <div className="flex items-center gap-1.5">
          <button
            onClick={() => availableDates.length > 0 && setCurrentDate(availableDates[0])}
            disabled={!hasPrev}
            title="Earliest date"
            className="p-1.5 rounded-lg border border-gray-300 dark:border-gray-700 text-gray-500 dark:text-gray-400 hover:text-gray-700 dark:hover:text-gray-200 hover:border-gray-500 transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
          >
            <ChevronsLeft size={14} />
          </button>
          <button
            onClick={() => shiftDate(-1)}
            disabled={!hasPrev}
            title="Previous date"
            className="p-1.5 rounded-lg border border-gray-300 dark:border-gray-700 text-gray-500 dark:text-gray-400 hover:text-gray-700 dark:hover:text-gray-200 hover:border-gray-500 transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
          >
            <ChevronLeft size={14} />
          </button>
          <div className="flex items-center gap-1.5">
            <Calendar size={14} className="text-gray-500 flex-shrink-0" />
            <input
              type="date"
              value={currentDate}
              onChange={(e) => setCurrentDate(e.target.value)}
              className="px-2 py-1.5 bg-white dark:bg-gray-800 border border-gray-300 dark:border-gray-700 rounded-lg text-sm text-gray-700 dark:text-gray-300 focus:outline-none focus:border-blue-600"
            />
          </div>
          <button
            onClick={() => shiftDate(1)}
            disabled={!hasNext}
            title="Next date"
            className="p-1.5 rounded-lg border border-gray-300 dark:border-gray-700 text-gray-500 dark:text-gray-400 hover:text-gray-700 dark:hover:text-gray-200 hover:border-gray-500 transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
          >
            <ChevronRight size={14} />
          </button>
          <button
            onClick={() => availableDates.length > 0 && setCurrentDate(availableDates[availableDates.length - 1])}
            disabled={!hasNext}
            title="Latest date"
            className="p-1.5 rounded-lg border border-gray-300 dark:border-gray-700 text-gray-500 dark:text-gray-400 hover:text-gray-700 dark:hover:text-gray-200 hover:border-gray-500 transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
          >
            <ChevronsRight size={14} />
          </button>
          {currentDate && (
            <button
              onClick={() => setCurrentDate("")}
              className="text-gray-400 hover:text-gray-600 dark:hover:text-gray-200"
              title="Show all time"
            >
              <X size={14} />
            </button>
          )}
        </div>
      </div>

      {/* Table */}
      <div className="border border-gray-200 dark:border-gray-800 rounded-xl overflow-hidden" style={{ background: "var(--surface)" }}>
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-gray-200 dark:border-gray-800 text-gray-500 dark:text-gray-400">
              <th className="px-4 py-3 text-left font-medium">Name</th>
              <th className="px-4 py-3 text-left font-medium">Type</th>
              <th className="px-4 py-3 text-left font-medium">IP Address</th>
              <th className="px-4 py-3 text-left font-medium">OS</th>
              <th className="px-4 py-3 text-left font-medium">Provider</th>
              <th className="px-4 py-3 text-left font-medium">Severity</th>
              <th className="px-4 py-3 text-left font-medium">Exposure</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-100 dark:divide-gray-800">
            {loading ? (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-gray-500">
                  <RefreshCw size={16} className="inline animate-spin mr-2" />Loading…
                </td>
              </tr>
            ) : filtered.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-gray-500">
                  No assets found. Upload a scan to populate inventory.
                </td>
              </tr>
            ) : (
              filtered.map((a) => (
                <tr key={a.id} className="hover:bg-gray-100/30 dark:hover:bg-gray-800/30 transition-colors">
                  <td className="px-4 py-3">
                    <div className="text-gray-900 dark:text-white font-medium truncate max-w-48">{a.display_name || a.raw_id}</div>
                    {a.fqdn && <div className="text-xs text-gray-500 truncate max-w-48">{a.fqdn}</div>}
                  </td>
                  <td className="px-4 py-3 text-gray-700 dark:text-gray-300">{a.asset_type || "—"}</td>
                  <td className="px-4 py-3 text-gray-700 dark:text-gray-300 font-mono text-xs">{a.ip_address || "—"}</td>
                  <td className="px-4 py-3 text-gray-500 dark:text-gray-400 text-xs truncate max-w-32">{a.os_version || "—"}</td>
                  <td className="px-4 py-3 text-gray-500 dark:text-gray-400 text-xs">{a.provider || "—"}</td>
                  <td className="px-4 py-3">{severityBadge(a.criticality)}</td>
                  <td className="px-4 py-3">
                    {a.is_internet_facing ? (
                      <span className="flex items-center gap-1 text-red-400 text-xs">
                        <Globe size={12} /> Internet
                      </span>
                    ) : (
                      <span className="text-gray-500 text-xs">Internal</span>
                    )}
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
