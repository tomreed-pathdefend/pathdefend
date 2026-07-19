"use client";
import { useState } from "react";
import { GitBranch, AlertTriangle, ChevronRight, Filter } from "lucide-react";

const mockPaths = [
  {
    id: "p1",
    entry: "Public S3 Bucket",
    target: "RDS Production Database",
    severity: "critical",
    steps: ["Public S3 Bucket", "Lambda Execution Role", "VPC Private Subnet", "RDS Production Database"],
    techniques: ["T1530 - Data from Cloud Storage", "T1078.004 - Valid Cloud Accounts"],
  },
  {
    id: "p2",
    entry: "IAM Misconfiguration",
    target: "EC2 Instance (Secrets)",
    severity: "critical",
    steps: ["IAM MisConfig (Dev Role)", "AssumeRole → Admin Policy", "EC2 Instance", "SSM Parameter Store"],
    techniques: ["T1078 - Valid Accounts", "T1552.005 - Cloud Instance Metadata API"],
  },
  {
    id: "p3",
    entry: "VPC Peering",
    target: "Internal API Gateway",
    severity: "high",
    steps: ["Peered VPC (Dev)", "Internal Load Balancer", "API Gateway (Private)"],
    techniques: ["T1021 - Remote Services", "T1190 - Exploit Public-Facing App"],
  },
  {
    id: "p4",
    entry: "Developer IAM Role",
    target: "Production S3 (PII)",
    severity: "high",
    steps: ["Dev IAM Role", "Cross-Account Trust", "S3 Bucket Policy Gap", "Production PII Bucket"],
    techniques: ["T1078.004 - Valid Cloud Accounts", "T1530 - Data from Cloud Storage"],
  },
  {
    id: "p5",
    entry: "Lambda (Unauthenticated)",
    target: "SQS → RDS Pipeline",
    severity: "medium",
    steps: ["Lambda (no auth)", "SQS Queue", "Worker Lambda", "RDS Write Access"],
    techniques: ["T1190 - Exploit Public-Facing App", "T1059 - Command and Scripting Interpreter"],
  },
];

const severityConfig: Record<string, { color: string; bg: string; border: string }> = {
  critical: { color: "text-red-400", bg: "bg-red-600/10", border: "border-red-600/30" },
  high: { color: "text-orange-400", bg: "bg-orange-600/10", border: "border-orange-600/30" },
  medium: { color: "text-yellow-400", bg: "bg-yellow-600/10", border: "border-yellow-600/30" },
  low: { color: "text-green-400", bg: "bg-green-600/10", border: "border-green-600/30" },
};

export default function AttackPathsPage() {
  const [selected, setSelected] = useState<string | null>(null);
  const [filter, setFilter] = useState<string>("all");

  const selectedPath = mockPaths.find((p) => p.id === selected);
  const filtered = filter === "all" ? mockPaths : mockPaths.filter((p) => p.severity === filter);

  return (
    <div>
      <div className="flex items-center justify-between mb-8">
        <div>
          <h1 className="text-2xl font-bold text-white mb-1">Attack Paths</h1>
          <p className="text-gray-400 text-sm">Discovered attack paths across your cloud infrastructure.</p>
        </div>
        <div className="flex items-center gap-2">
          <Filter size={14} className="text-gray-500" />
          <select
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            className="bg-gray-800 border border-gray-700 text-gray-300 text-sm rounded-lg px-3 py-1.5 focus:outline-none focus:border-blue-600"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
          </select>
        </div>
      </div>

      <div className="grid lg:grid-cols-5 gap-6">
        {/* Path List */}
        <div className="lg:col-span-2 space-y-3">
          {filtered.map((path) => {
            const sc = severityConfig[path.severity];
            const isSelected = selected === path.id;
            return (
              <button
                key={path.id}
                onClick={() => setSelected(isSelected ? null : path.id)}
                className={`w-full text-left border rounded-xl p-4 transition-colors ${
                  isSelected ? "border-blue-600/50 bg-blue-600/5" : "border-gray-800 hover:border-gray-700"
                }`}
                style={isSelected ? {} : { background: "var(--surface)" }}
              >
                <div className="flex items-start justify-between gap-3 mb-3">
                  <div className="flex items-center gap-2">
                    <GitBranch size={14} className="text-gray-500 flex-shrink-0 mt-0.5" />
                    <span className="text-sm font-medium text-white leading-snug">{path.entry}</span>
                  </div>
                  <span className={`text-xs px-2 py-0.5 rounded border flex-shrink-0 font-medium ${sc.color} ${sc.bg} ${sc.border}`}>
                    {path.severity}
                  </span>
                </div>
                <div className="flex items-center gap-2 text-xs text-gray-500 ml-5">
                  <ChevronRight size={10} />
                  <span className="truncate">{path.target}</span>
                  <span className="flex-shrink-0">· {path.steps.length} steps</span>
                </div>
              </button>
            );
          })}
        </div>

        {/* Path Detail */}
        <div className="lg:col-span-3">
          {selectedPath ? (
            <div className="border border-gray-800 rounded-xl p-6" style={{ background: "var(--surface)" }}>
              <div className="flex items-center justify-between mb-6">
                <h2 className="font-semibold text-white">Attack Path Detail</h2>
                <span className={`text-xs px-2 py-1 rounded border font-medium ${severityConfig[selectedPath.severity].color} ${severityConfig[selectedPath.severity].bg} ${severityConfig[selectedPath.severity].border}`}>
                  {selectedPath.severity}
                </span>
              </div>

              {/* Path Visualization */}
              <div className="mb-6">
                <div className="text-xs text-gray-500 uppercase mb-3">Attack Chain</div>
                <div className="space-y-2">
                  {selectedPath.steps.map((step, i) => (
                    <div key={i} className="flex items-center gap-3">
                      <div className={`w-6 h-6 rounded-full flex items-center justify-center text-xs font-bold flex-shrink-0 ${
                        i === 0 ? "bg-orange-600 text-white" :
                        i === selectedPath.steps.length - 1 ? "bg-red-600 text-white" :
                        "bg-gray-700 text-gray-300"
                      }`}>
                        {i + 1}
                      </div>
                      <div className={`flex-1 px-3 py-2 rounded-lg text-sm border ${
                        i === 0 ? "border-orange-600/30 bg-orange-600/10 text-orange-300" :
                        i === selectedPath.steps.length - 1 ? "border-red-600/30 bg-red-600/10 text-red-300" :
                        "border-gray-700 bg-gray-800 text-gray-300"
                      }`}>
                        {step}
                      </div>
                      {i < selectedPath.steps.length - 1 && (
                        <ChevronRight size={12} className="text-gray-600 absolute left-3" />
                      )}
                    </div>
                  ))}
                </div>
              </div>

              {/* MITRE Techniques */}
              <div>
                <div className="text-xs text-gray-500 uppercase mb-3">MITRE ATT&CK Techniques</div>
                <div className="space-y-2">
                  {selectedPath.techniques.map((t, i) => (
                    <div key={i} className="flex items-center gap-2">
                      <AlertTriangle size={12} className="text-yellow-500 flex-shrink-0" />
                      <span className="text-sm text-gray-300 font-mono">{t}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          ) : (
            <div className="border border-gray-800 rounded-xl p-12 flex flex-col items-center justify-center text-center" style={{ background: "var(--surface)" }}>
              <GitBranch size={32} className="text-gray-700 mb-4" />
              <p className="text-gray-500 text-sm">Select an attack path to view details</p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
