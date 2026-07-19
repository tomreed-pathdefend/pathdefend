"use client";
import { Shield, Scan, GitBranch, AlertTriangle, TrendingUp, CheckCircle, Clock, XCircle } from "lucide-react";

const stats = [
  { label: "Active Scans", value: "3", icon: Scan, color: "text-blue-400", bg: "bg-blue-600/10" },
  { label: "Attack Paths Found", value: "47", icon: GitBranch, color: "text-orange-400", bg: "bg-orange-600/10" },
  { label: "Critical Findings", value: "12", icon: AlertTriangle, color: "text-red-400", bg: "bg-red-600/10" },
  { label: "Assets Protected", value: "284", icon: Shield, color: "text-green-400", bg: "bg-green-600/10" },
];

const recentScans = [
  { id: 1, name: "AWS Production", provider: "aws", status: "completed", findings: 18, time: "2 hours ago" },
  { id: 2, name: "Azure Dev Env", provider: "azure", status: "running", findings: null, time: "Running..." },
  { id: 3, name: "AWS Staging", provider: "aws", status: "completed", findings: 5, time: "Yesterday" },
  { id: 4, name: "GCP Analytics", provider: "gcp", status: "failed", findings: null, time: "2 days ago" },
];

const topPaths = [
  { path: "Public S3 → Lambda → RDS", severity: "critical", steps: 3 },
  { path: "IAM MisConfig → EC2 → Secrets", severity: "high", steps: 4 },
  { path: "VPC Peering → Internal API", severity: "high", steps: 2 },
  { path: "Dev IAM Role → Prod Bucket", severity: "medium", steps: 5 },
];

const statusIcon = (status: string) => {
  switch (status) {
    case "completed": return <CheckCircle size={14} className="text-green-400" />;
    case "running": return <Clock size={14} className="text-blue-400" />;
    case "failed": return <XCircle size={14} className="text-red-400" />;
    default: return null;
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

export default function DashboardPage() {
  return (
    <div>
      <div className="mb-8">
        <h1 className="text-2xl font-bold text-white mb-1">Dashboard</h1>
        <p className="text-gray-400 text-sm">Overview of your attack surface and security posture.</p>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 mb-8">
        {stats.map(({ label, value, icon: Icon, color, bg }) => (
          <div key={label} className="border border-gray-800 rounded-xl p-5" style={{ background: "var(--surface)" }}>
            <div className={`w-9 h-9 rounded-lg ${bg} flex items-center justify-center mb-3`}>
              <Icon className={color} size={18} />
            </div>
            <div className="text-2xl font-bold text-white mb-0.5">{value}</div>
            <div className="text-sm text-gray-400">{label}</div>
          </div>
        ))}
      </div>

      <div className="grid lg:grid-cols-2 gap-6">
        {/* Recent Scans */}
        <div className="border border-gray-800 rounded-xl" style={{ background: "var(--surface)" }}>
          <div className="px-5 py-4 border-b border-gray-800 flex items-center justify-between">
            <h2 className="font-semibold text-white">Recent Scans</h2>
            <a href="/scans" className="text-xs text-blue-400 hover:text-blue-300">View all</a>
          </div>
          <div className="divide-y divide-gray-800">
            {recentScans.map((scan) => (
              <div key={scan.id} className="px-5 py-4 flex items-center justify-between">
                <div className="flex items-center gap-3">
                  {statusIcon(scan.status)}
                  <div>
                    <div className="text-sm font-medium text-white">{scan.name}</div>
                    <div className="text-xs text-gray-500 uppercase">{scan.provider} · {scan.time}</div>
                  </div>
                </div>
                <div className="text-right">
                  {scan.findings !== null ? (
                    <div className="text-sm font-medium text-white">{scan.findings} findings</div>
                  ) : (
                    <div className="text-sm text-gray-500">—</div>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Top Attack Paths */}
        <div className="border border-gray-800 rounded-xl" style={{ background: "var(--surface)" }}>
          <div className="px-5 py-4 border-b border-gray-800 flex items-center justify-between">
            <h2 className="font-semibold text-white">Top Attack Paths</h2>
            <a href="/attack-paths" className="text-xs text-blue-400 hover:text-blue-300">View all</a>
          </div>
          <div className="divide-y divide-gray-800">
            {topPaths.map((item, i) => (
              <div key={i} className="px-5 py-4 flex items-center justify-between gap-4">
                <div className="flex items-center gap-3 min-w-0">
                  <TrendingUp size={14} className="text-gray-500 flex-shrink-0" />
                  <div className="text-sm text-gray-300 truncate">{item.path}</div>
                </div>
                <div className="flex items-center gap-3 flex-shrink-0">
                  <span className="text-xs text-gray-500">{item.steps} steps</span>
                  {severityBadge(item.severity)}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
