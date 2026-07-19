"use client";
import { useEffect, useState } from "react";
import { ArrowRight, Filter, Calendar, ChevronLeft, ChevronRight, ChevronsLeft, ChevronsRight, X, FileText } from "lucide-react";
import { api, type Scan } from "@/lib/api";
import RawFileModal from "@/components/RawFileModal";
import DatePageNav from "@/components/DatePageNav";

type Edge = {
  src_id: string; src_name: string; src_type: string; src_ip: string; src_facing: boolean;
  tgt_id: string; tgt_name: string; tgt_type: string; tgt_ip: string; tgt_critical: boolean;
  protocol: string; port: string;
  first_seen_at: string; last_seen_at: string;
};

const typeColor: Record<string, string> = {
  Server:   "bg-purple-600/20 text-purple-400 border-purple-600/30",
  Endpoint: "bg-blue-600/20 text-blue-400 border-blue-600/30",
  Network:  "bg-cyan-600/20 text-cyan-400 border-cyan-600/30",
  Cloud:    "bg-sky-600/20 text-sky-400 border-sky-600/30",
  Asset:    "bg-gray-100/40 dark:bg-gray-600/20 text-gray-500 dark:text-gray-400 border-gray-600/30",
};

function TypeBadge({ type }: { type: string }) {
  const cls = typeColor[type] ?? typeColor.Asset;
  return (
    <span className={`text-xs px-1.5 py-0.5 rounded border font-medium ${cls}`}>{type}</span>
  );
}

function ProtoTag({ protocol, port }: { protocol: string; port: string }) {
  const label = protocol && port && port !== "0" ? `${protocol}:${port}` : protocol || port || "—";
  return (
    <span className="text-xs font-mono bg-white dark:bg-gray-800 border border-gray-300 dark:border-gray-700 text-gray-500 dark:text-gray-400 px-1.5 py-0.5 rounded">
      {label}
    </span>
  );
}

function fmtTime(iso: string): string {
  if (!iso) return "—";
  const normalized = iso.endsWith("Z") || iso.includes("+") ? iso : iso + "Z";
  const d = new Date(normalized);
  if (isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: "short", day: "numeric", year: "numeric",
    hour: "2-digit", minute: "2-digit",
  });
}

export default function NetworkPage() {
  const [edges, setEdges] = useState<Edge[]>([]);
  const [breakdown, setBreakdown] = useState<Record<string, number>>({});
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [protoFilter, setProtoFilter] = useState("all");
  const [search, setSearch] = useState("");
  const [currentDate, setCurrentDate] = useState("");
  const [availableDates, setAvailableDates] = useState<string[]>([]);
  const [showSourceScans, setShowSourceScans] = useState(false);
  const [scansForDate, setScansForDate] = useState<Scan[]>([]);
  const [scansLoading, setScansLoading] = useState(false);
  const [rawScan, setRawScan] = useState<Scan | null>(null);
  const [rawContent, setRawContent] = useState<string | null>(null);
  const [rawError, setRawError] = useState("");
  const [rawLoading, setRawLoading] = useState(false);

  useEffect(() => {
    api.getNetworkAvailableDates()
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
    api.getNetworkEdges({
      date_from: currentDate || undefined,
      date_to: currentDate || undefined,
    })
      .then((res) => {
        setTotal(res.total);
        setBreakdown(res.protocol_breakdown);
        setEdges(res.edges as Edge[]);
      })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, [currentDate]);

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

  const protocols = ["all", ...Object.keys(breakdown).sort()];

  const filtered = edges.filter((e) => {
    if (protoFilter !== "all" && e.protocol !== protoFilter) return false;
    if (search) {
      const s = search.toLowerCase();
      if (!e.src_name.toLowerCase().includes(s) && !e.tgt_name.toLowerCase().includes(s) &&
          !e.src_ip.toLowerCase().includes(s) && !e.tgt_ip.toLowerCase().includes(s)) return false;
    }
    return true;
  });

  const stats = [
    { label: "Total Edges", value: loading ? "—" : String(total) },
    { label: "Protocols", value: loading ? "—" : String(Object.keys(breakdown).length) },
    { label: "Internet-Facing Sources", value: loading ? "—" : String(edges.filter(e => e.src_facing).length) },
    { label: "Critical Targets", value: loading ? "—" : String(new Set(edges.filter(e => e.tgt_critical).map(e => e.tgt_id)).size) },
  ];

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
          <h1 className="text-2xl font-bold text-gray-900 dark:text-white mb-1">Network Edges</h1>
          <p className="text-gray-500 dark:text-gray-400 text-sm">All observed network connections between assets in your environment.</p>
        </div>
        <button
          onClick={openSourceScans}
          className="flex items-center gap-1.5 text-sm text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white border border-gray-300 dark:border-gray-700 px-3 py-1.5 rounded-lg transition-colors"
        >
          <FileText size={14} /> Source Scans
        </button>
      </div>
      <DatePageNav date={currentDate} />

      {/* Stats */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
        {stats.map(({ label, value }) => (
          <div key={label} className="border border-gray-200 dark:border-gray-800 rounded-xl p-5" style={{ background: "var(--surface)" }}>
            <div className="text-2xl font-bold text-gray-900 dark:text-white mb-0.5">{value}</div>
            <div className="text-sm text-gray-500 dark:text-gray-400">{label}</div>
          </div>
        ))}
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-3 mb-4">
        <div className="flex items-center gap-2">
          <Filter size={14} className="text-gray-500" />
          <select
            value={protoFilter}
            onChange={(e) => setProtoFilter(e.target.value)}
            className="bg-white dark:bg-gray-800 border border-gray-300 dark:border-gray-700 text-gray-700 dark:text-gray-300 text-sm rounded-lg px-3 py-1.5 focus:outline-none focus:border-blue-600"
          >
            {protocols.map((p) => (
              <option key={p} value={p}>{p === "all" ? "All Protocols" : p.toUpperCase()}</option>
            ))}
          </select>
        </div>
        <input
          type="text"
          placeholder="Search by asset name or IP..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          className="bg-white dark:bg-gray-800 border border-gray-300 dark:border-gray-700 text-gray-700 dark:text-gray-300 text-sm rounded-lg px-3 py-1.5 focus:outline-none focus:border-blue-600 w-72"
        />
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
        {!loading && (
          <span className="text-xs text-gray-500 ml-auto">{filtered.length} edges</span>
        )}
      </div>

      {/* Table */}
      <div className="border border-gray-200 dark:border-gray-800 rounded-xl overflow-hidden" style={{ background: "var(--surface)" }}>
        <div className="grid text-xs text-gray-500 uppercase px-5 py-3 border-b border-gray-200 dark:border-gray-800"
          style={{ gridTemplateColumns: "1fr 28px 1fr 110px 160px 160px" }}>
          <span>Source</span>
          <span />
          <span>Target</span>
          <span>Protocol</span>
          <span>First Seen</span>
          <span>Last Seen</span>
        </div>
        {loading ? (
          <div className="px-5 py-10 text-center text-gray-500 text-sm">Loading...</div>
        ) : filtered.length === 0 ? (
          <div className="px-5 py-10 text-center text-gray-500 text-sm">No edges found.</div>
        ) : (
          <div className="divide-y divide-gray-100 dark:divide-gray-800 max-h-[60vh] overflow-y-auto">
            {filtered.map((e, i) => (
              <div
                key={i}
                className="grid items-center px-5 py-3 hover:bg-gray-100/30 dark:hover:bg-gray-800/30 transition-colors text-sm"
                style={{ gridTemplateColumns: "1fr 28px 1fr 110px 160px 160px" }}
              >
                <div className="flex items-center gap-2 min-w-0">
                  <TypeBadge type={e.src_type} />
                  <span className="text-gray-700 dark:text-gray-300 truncate" title={e.src_name}>{e.src_name || e.src_ip}</span>
                  {e.src_facing && (
                    <span className="text-xs text-orange-400 flex-shrink-0">ext</span>
                  )}
                </div>
                <ArrowRight size={13} className="text-gray-500 dark:text-gray-600 flex-shrink-0 mx-auto" />
                <div className="flex items-center gap-2 min-w-0">
                  <TypeBadge type={e.tgt_type} />
                  <span className="text-gray-700 dark:text-gray-300 truncate" title={e.tgt_name}>{e.tgt_name || e.tgt_ip}</span>
                  {e.tgt_critical && (
                    <span className="text-xs text-red-400 flex-shrink-0">critical</span>
                  )}
                </div>
                <ProtoTag protocol={e.protocol} port={e.port} />
                <span className="text-xs text-gray-500">{fmtTime(e.first_seen_at)}</span>
                <span className="text-xs text-gray-500 dark:text-gray-400">{fmtTime(e.last_seen_at)}</span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
