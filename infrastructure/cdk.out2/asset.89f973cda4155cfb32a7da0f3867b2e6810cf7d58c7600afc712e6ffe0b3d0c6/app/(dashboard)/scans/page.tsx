"use client";
import { useState } from "react";
import { Plus, Scan, CheckCircle, Clock, XCircle, RefreshCw, ChevronRight } from "lucide-react";

const mockScans = [
  { id: "s1", name: "AWS Production", provider: "aws", status: "completed", findings: 18, critical: 4, high: 7, created: "2026-06-20 14:32" },
  { id: "s2", name: "Azure Dev Environment", provider: "azure", status: "running", findings: null, critical: null, high: null, created: "2026-06-20 16:01" },
  { id: "s3", name: "AWS Staging", provider: "aws", status: "completed", findings: 5, critical: 1, high: 2, created: "2026-06-19 09:15" },
  { id: "s4", name: "GCP Analytics Cluster", provider: "gcp", status: "failed", findings: null, critical: null, high: null, created: "2026-06-18 22:44" },
  { id: "s5", name: "AWS Development", provider: "aws", status: "completed", findings: 31, critical: 8, high: 12, created: "2026-06-17 11:00" },
];

const providerColors: Record<string, string> = {
  aws: "bg-orange-600/20 text-orange-400",
  azure: "bg-blue-600/20 text-blue-400",
  gcp: "bg-green-600/20 text-green-400",
};

const StatusBadge = ({ status }: { status: string }) => {
  const map: Record<string, { icon: React.ReactNode; label: string; cls: string }> = {
    completed: { icon: <CheckCircle size={12} />, label: "Completed", cls: "text-green-400 bg-green-600/10 border-green-600/30" },
    running: { icon: <Clock size={12} />, label: "Running", cls: "text-blue-400 bg-blue-600/10 border-blue-600/30" },
    failed: { icon: <XCircle size={12} />, label: "Failed", cls: "text-red-400 bg-red-600/10 border-red-600/30" },
    pending: { icon: <RefreshCw size={12} />, label: "Pending", cls: "text-gray-400 bg-gray-600/10 border-gray-600/30" },
  };
  const s = map[status] ?? map.pending;
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs px-2 py-1 rounded border font-medium ${s.cls}`}>
      {s.icon} {s.label}
    </span>
  );
};

export default function ScansPage() {
  const [showNew, setShowNew] = useState(false);
  const [provider, setProvider] = useState("aws");
  const [scanName, setScanName] = useState("");

  return (
    <div>
      <div className="flex items-center justify-between mb-8">
        <div>
          <h1 className="text-2xl font-bold text-white mb-1">Scans</h1>
          <p className="text-gray-400 text-sm">Cloud infrastructure scans and results.</p>
        </div>
        <button
          onClick={() => setShowNew(true)}
          className="flex items-center gap-2 bg-blue-600 hover:bg-blue-500 text-white px-4 py-2 rounded-lg text-sm font-medium transition-colors"
        >
          <Plus size={16} /> New Scan
        </button>
      </div>

      {/* New Scan Modal */}
      {showNew && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm">
          <div className="border border-gray-800 rounded-xl p-8 w-full max-w-md" style={{ background: "var(--surface)" }}>
            <h2 className="text-lg font-bold text-white mb-6">New Scan</h2>
            <div className="space-y-5">
              <div>
                <label className="block text-sm text-gray-400 mb-1.5">Scan Name</label>
                <input
                  type="text"
                  value={scanName}
                  onChange={(e) => setScanName(e.target.value)}
                  placeholder="e.g. AWS Production"
                  className="w-full px-4 py-2.5 rounded-lg border border-gray-700 bg-gray-900 text-white placeholder-gray-600 focus:outline-none focus:border-blue-600 text-sm"
                />
              </div>
              <div>
                <label className="block text-sm text-gray-400 mb-1.5">Cloud Provider</label>
                <div className="grid grid-cols-3 gap-2">
                  {["aws", "azure", "gcp"].map((p) => (
                    <button
                      key={p}
                      onClick={() => setProvider(p)}
                      className={`py-2.5 rounded-lg border text-sm font-medium uppercase transition-colors ${
                        provider === p
                          ? "border-blue-600 bg-blue-600/20 text-blue-400"
                          : "border-gray-700 text-gray-400 hover:border-gray-500"
                      }`}
                    >
                      {p}
                    </button>
                  ))}
                </div>
              </div>
              <div className="flex gap-3 pt-2">
                <button
                  onClick={() => setShowNew(false)}
                  className="flex-1 py-2.5 rounded-lg border border-gray-700 text-gray-400 hover:text-white text-sm font-medium transition-colors"
                >
                  Cancel
                </button>
                <button
                  onClick={() => setShowNew(false)}
                  className="flex-1 py-2.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-sm font-medium transition-colors"
                >
                  Start Scan
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Scans Table */}
      <div className="border border-gray-800 rounded-xl overflow-hidden" style={{ background: "var(--surface)" }}>
        <table className="w-full">
          <thead>
            <tr className="border-b border-gray-800 text-xs text-gray-500 uppercase">
              <th className="text-left px-5 py-3 font-medium">Name</th>
              <th className="text-left px-5 py-3 font-medium">Provider</th>
              <th className="text-left px-5 py-3 font-medium">Status</th>
              <th className="text-left px-5 py-3 font-medium">Findings</th>
              <th className="text-left px-5 py-3 font-medium">Created</th>
              <th className="px-5 py-3" />
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-800">
            {mockScans.map((scan) => (
              <tr key={scan.id} className="hover:bg-gray-800/30 transition-colors">
                <td className="px-5 py-4">
                  <div className="flex items-center gap-2">
                    <Scan size={14} className="text-gray-500" />
                    <span className="text-sm font-medium text-white">{scan.name}</span>
                  </div>
                </td>
                <td className="px-5 py-4">
                  <span className={`text-xs px-2 py-1 rounded font-semibold uppercase ${providerColors[scan.provider]}`}>
                    {scan.provider}
                  </span>
                </td>
                <td className="px-5 py-4">
                  <StatusBadge status={scan.status} />
                </td>
                <td className="px-5 py-4">
                  {scan.findings !== null ? (
                    <div className="flex items-center gap-3 text-sm">
                      <span className="text-white">{scan.findings}</span>
                      {scan.critical !== null && (
                        <span className="text-red-400">{scan.critical} critical</span>
                      )}
                    </div>
                  ) : (
                    <span className="text-gray-500 text-sm">—</span>
                  )}
                </td>
                <td className="px-5 py-4 text-sm text-gray-400">{scan.created}</td>
                <td className="px-5 py-4">
                  <button className="text-gray-500 hover:text-white transition-colors">
                    <ChevronRight size={16} />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
