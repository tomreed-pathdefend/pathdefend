"use client";
import { useState, useEffect } from "react";
import { Printer, ShieldAlert, ShieldCheck, ShieldX, AlertTriangle, CheckCircle2, Circle } from "lucide-react";
import { api, Scan } from "@/lib/api";

// ── K-12 Board Report Language Library ────────────────────────────────────────
// Plain English for each K-12 attack path — written for superintendents and
// school board members, not security teams. No CVE IDs, no MITRE codes.

interface PathCard {
  title: string;
  what: string;   // What is happening — one sentence max
  why: string;    // Why it matters for K-12
  action: string; // What to do — non-technical directive
}

const K12_LIBRARY: Record<string, PathCard> = {
  "AP-K12-001": {
    title: "Staff Email Can Lead to Full Network Compromise",
    what: "A staff member's computer is one phishing email away from giving an attacker access to the systems that control every account in your district.",
    why: "Phishing staff accounts is the most common starting point in K-12 breaches. Once an attacker reaches a domain controller, they control every login in the district — staff, administrators, and students alike.",
    action: "Require multi-factor authentication for all staff accounts. Deploy mandatory phishing awareness training district-wide.",
  },
  "AP-K12-002": {
    title: "Internet-Facing Server Has a Path to Internal Systems",
    what: "A server accessible from the internet — likely your student information system or a vendor portal — has a confirmed route to reach critical internal systems.",
    why: "This is the type of misconfiguration exploited in the December 2024 PowerSchool breach, which exposed student records for millions of students across North America.",
    action: "Move public-facing servers behind a firewall with restricted access. Apply all pending security patches immediately.",
  },
  "AP-K12-003": {
    title: "Critical Unpatched Vulnerability on a Student Records Server",
    what: "Your student information system or a critical server has a known, publicly exploited security flaw that has not been patched.",
    why: "Unpatched servers holding FERPA-regulated student data are a primary target for ransomware groups that specialize in attacking schools. Attackers actively scan the internet for these weaknesses.",
    action: "Apply the pending security patch immediately. If patching requires downtime, schedule an emergency maintenance window within 72 hours.",
  },
  "AP-K12-004": {
    title: "Student Devices May Be Able to Reach Administrative Systems",
    what: "Based on the tools present in your environment, student devices may have a path to reach staff and administrative systems.",
    why: "Students accessing administrative systems is a primary vector for grade tampering, data theft, and as a launchpad for wider network attacks against district infrastructure.",
    action: "Verify that your network properly isolates student devices from all administrative and server systems.",
  },
  "AP-K12-005": {
    title: "Vendor Account Could Reach Your Entire Network",
    what: "A third-party vendor with network access — such as your SIS support provider — has credentials that, if compromised, could allow access to internal district systems.",
    why: "Vendor credentials are targeted specifically because vendors often have broad, persistent access. The December 2024 PowerSchool breach originated through a vendor support account with excessive privileges.",
    action: "Audit all vendor accounts. Require multi-factor authentication for vendor logins. Disable vendor access whenever it is not actively in use.",
  },
  "AP-K12-006": {
    title: "Student and Administrative Networks Are Not Separated",
    what: "Your network does not have a firewall boundary between student devices and administrative or server systems.",
    why: "A flat network means any device on the student network — a compromised Chromebook or a student intentionally probing the network — can directly reach servers containing grades, financial data, and student records.",
    action: "Configure firewall rules and VLAN separation to block all traffic from the student network to server and administrative systems.",
  },
  "AP-K12-007": {
    title: "Disabled Account Is Still Communicating on Your Network",
    what: "A user account that was deactivated in your system is still generating network activity. This should not be possible.",
    why: "This is a recognized indicator of unauthorized persistent access. Attackers who gain a foothold often use disabled or overlooked accounts to avoid detection while maintaining access.",
    action: "Immediately investigate the device associated with this account. Reset all related passwords and review the account's activity history.",
  },
  "AP-K12-008": {
    title: "Student Devices Have a Confirmed Path to Your Server Network",
    what: "Your network traffic logs confirm that student devices are actively communicating with your server network, crossing what should be a security boundary.",
    why: "An attacker starting from a compromised student device can reach your student records database without passing through any firewall. This is the exact path used in documented K-12 breaches.",
    action: "Block all traffic from the student network segment to the server network at the firewall. Any exceptions must be explicitly approved and logged.",
  },
  "AP-K12-009": {
    title: "Unauthorized Direct Access to Student Records Database",
    what: "A workstation is connecting directly to your Student Information System database, bypassing the web application that should be the only access point.",
    why: "Normal PowerSchool access goes through the web application, which enforces login controls. A direct database connection bypasses all of those controls, allowing bulk export of all student records with no audit trail.",
    action: "Block all direct database connections to the SIS server except from the application server tier. Investigate who initiated the connection and when.",
  },
  "AP-K12-010": {
    title: "Administrator Credentials Exposed to Internet Risk",
    what: "A workstation used by a Domain Administrator — someone with access to every account and system in the district — is being used for general internet browsing.",
    why: "Administrator accounts on internet-connected machines are the single highest-risk configuration in any school network. One successful phishing email or malicious website gives an attacker complete control of the entire district.",
    action: "Prohibit internet browsing on administrator workstations. Administrators should use separate, isolated machines for privileged tasks.",
  },
};

// Fallback for paths not in the library (forward-compatible)
function genericCard(name: string, severity: string): PathCard {
  const sev = severity.toLowerCase();
  return {
    title: name.replace(/→/g, "to").replace(/_/g, " "),
    what: sev === "critical"
      ? "A critical attack route exists that could allow an unauthorized party to access sensitive district systems."
      : "A security gap has been identified that could be exploited to access district systems or data.",
    why: sev === "critical"
      ? "This issue is rated critical because it represents an immediate, high-likelihood threat to district data and operations."
      : "Unaddressed security gaps accumulate over time and can be combined by attackers to reach sensitive systems.",
    action: "Review with your IT team and schedule remediation within your next maintenance window.",
  };
}

// ── Helpers ────────────────────────────────────────────────────────────────────

const SEV_ORDER: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };

function riskBand(score: number): { level: string; color: string; barColor: string; verdict: string } {
  if (score >= 7.5) return {
    level: "CRITICAL RISK",
    color: "text-red-500",
    barColor: "bg-red-600",
    verdict: "PathDefend has identified critical security issues that require immediate attention from your IT team.",
  };
  if (score >= 5) return {
    level: "HIGH RISK",
    color: "text-orange-400",
    barColor: "bg-orange-500",
    verdict: "Significant security gaps exist. Prompt action is recommended before these issues are exploited.",
  };
  if (score >= 3) return {
    level: "MODERATE RISK",
    color: "text-yellow-400",
    barColor: "bg-yellow-500",
    verdict: "Some security issues were found. Schedule remediation in the near term.",
  };
  return {
    level: "LOW RISK",
    color: "text-green-400",
    barColor: "bg-green-600",
    verdict: "No critical issues were found in this scan. Continue regular monitoring.",
  };
}

type ComplianceStatus = "at-risk" | "partial" | "ok";

interface ComplianceItem {
  name: string;
  status: ComplianceStatus;
  note: string;
}

function deriveCompliance(criticalPaths: number, highPaths: number): ComplianceItem[] {
  return [
    {
      name: "FERPA",
      status: criticalPaths > 0 ? "at-risk" : highPaths > 0 ? "partial" : "ok",
      note: criticalPaths > 0
        ? "Student record systems are reachable via attack paths"
        : highPaths > 0 ? "Potential indirect exposure to student records"
        : "No direct student record exposure detected",
    },
    {
      name: "NIST CSF 2.0",
      status: criticalPaths > 0 ? "at-risk" : highPaths > 0 ? "partial" : "ok",
      note: criticalPaths > 0
        ? "Identify and Protect functions need immediate attention"
        : highPaths > 0 ? "Some control gaps present in Respond function"
        : "Core functions appear addressed",
    },
    {
      name: "CISA K-12 Guidance",
      status: criticalPaths > 0 ? "at-risk" : highPaths > 0 ? "partial" : "ok",
      note: criticalPaths > 0
        ? "High-priority attack vectors flagged by CISA K-12 advisories are present"
        : highPaths > 0 ? "Some recommended K-12 controls are missing"
        : "CISA priority areas appear addressed",
    },
    {
      name: "CIS Controls v8",
      status: criticalPaths > 2 ? "at-risk" : criticalPaths > 0 || highPaths > 0 ? "partial" : "ok",
      note: criticalPaths > 2
        ? "Multiple critical control gaps detected"
        : criticalPaths > 0 ? "Some CIS controls require attention"
        : "Controls appear adequate",
    },
  ];
}

function ComplianceIcon({ status }: { status: ComplianceStatus }) {
  if (status === "at-risk") return <ShieldX size={16} className="text-red-500 flex-shrink-0" />;
  if (status === "partial") return <ShieldAlert size={16} className="text-yellow-400 flex-shrink-0" />;
  return <ShieldCheck size={16} className="text-green-400 flex-shrink-0" />;
}

const SEV_BADGE: Record<string, string> = {
  critical: "bg-red-900/40 text-red-400 border-red-800 print:bg-red-50 print:text-red-700 print:border-red-300",
  high: "bg-orange-900/40 text-orange-400 border-orange-800 print:bg-orange-50 print:text-orange-700 print:border-orange-300",
  medium: "bg-yellow-900/40 text-yellow-400 border-yellow-800 print:bg-yellow-50 print:text-yellow-700 print:border-yellow-300",
  low: "bg-green-900/40 text-green-400 border-green-800 print:bg-green-50 print:text-green-700 print:border-green-300",
};

const SEV_LABEL: Record<string, string> = {
  critical: "Immediate Threat",
  high: "Significant Risk",
  medium: "Moderate Risk",
  low: "Low Priority",
};

// ── Page ──────────────────────────────────────────────────────────────────────

export default function ReportPage() {
  const [scans, setScans] = useState<Scan[]>([]);
  const [livePaths, setLivePaths] = useState<Array<{ id: string; pattern_id: string; severity: string; entry: string; target: string }>>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    Promise.all([
      api.getScans().then((all) => all.filter((s) => s.status === "completed")),
      api.listAttackPaths().catch(() => []),
    ]).then(([completedScans, paths]) => {
      setScans(completedScans);
      setLivePaths(paths);
    }).catch(() => {}).finally(() => setLoading(false));
  }, []);

  if (loading) {
    return <div className="flex items-center justify-center h-64 text-gray-500 text-sm">Loading report…</div>;
  }

  const hasData = scans.length > 0 || livePaths.length > 0;

  if (!hasData) {
    return (
      <div className="max-w-2xl mx-auto mt-20 text-center">
        <AlertTriangle size={40} className="text-gray-500 dark:text-gray-600 mx-auto mb-4" />
        <h2 className="text-gray-900 dark:text-white font-semibold text-lg mb-2">No scan data yet</h2>
        <p className="text-gray-500 dark:text-gray-400 text-sm">Load a template or run a scan to generate your board report.</p>
      </div>
    );
  }

  // ── Aggregate stats from scans ──────────────────────────────────────────────
  const totalAssets = scans.reduce((s, sc) => s + (sc.result_summary?.assets_discovered ?? 0), 0);
  const totalScans = scans.length;

  // Risk score: prefer live attack paths count, fall back to scan score
  const scanScores = scans.filter((s) => s.result_summary?.risk_score != null);
  const avgScanScore = scanScores.length > 0
    ? scanScores.reduce((sum, s) => sum + (s.result_summary.risk_score ?? 0), 0) / scanScores.length
    : 0;

  // Build findings from live attack paths (primary) + scan attack paths (fallback)
  type FindingEntry = { pattern_id: string; name: string; severity: string; techniques: string[]; source: "live" | "scan" };
  const livePathFull: FindingEntry[] = livePaths.map((p) => ({
    pattern_id: p.pattern_id,
    name: p.pattern_id,
    severity: p.severity,
    techniques: [],
    source: "live",
  }));

  // Merge scan paths that aren't already in live list
  const liveIds = new Set(livePaths.map((p) => p.pattern_id));
  const scanPathEntries: FindingEntry[] = [];
  for (const sc of scans) {
    for (const sp of sc.result_summary?.attack_paths ?? []) {
      const pid = (sp as { id?: string; name: string }).id ?? sp.name;
      if (!liveIds.has(pid)) {
        scanPathEntries.push({
          pattern_id: pid,
          name: sp.name,
          severity: sp.severity,
          techniques: sp.techniques ?? [],
          source: "scan" as const,
        });
        liveIds.add(pid);
      }
    }
  }

  const allFindings = [...livePathFull, ...scanPathEntries]
    .sort((a, b) => (SEV_ORDER[b.severity] ?? 0) - (SEV_ORDER[a.severity] ?? 0));

  const criticalCount = allFindings.filter((f) => f.severity === "critical").length;
  const highCount = allFindings.filter((f) => f.severity === "high").length;

  // Derive risk score: use scan avg if available, else derive from path counts
  const derivedScore = allFindings.length > 0
    ? Math.min(10, criticalCount * 2.5 + highCount * 1.5 + 1.0)
    : 0;
  const riskScore = Math.round((avgScanScore > 0 ? avgScanScore : derivedScore) * 10) / 10;
  const band = riskBand(riskScore);
  const scorePct = Math.round(riskScore * 10);

  const compliance = deriveCompliance(criticalCount, highCount);
  const reportDate = new Date().toLocaleDateString("en-US", { year: "numeric", month: "long", day: "numeric" });

  // Summarize critical + high for the executive opening
  const openingLine = allFindings.length === 0
    ? "No active attack paths were detected. Continue monitoring."
    : criticalCount > 0
      ? `PathDefend identified ${allFindings.length} security issue${allFindings.length !== 1 ? "s" : ""}, including ${criticalCount} that require${criticalCount === 1 ? "s" : ""} immediate attention.`
      : `PathDefend identified ${allFindings.length} security issue${allFindings.length !== 1 ? "s" : ""}. No critical-severity issues are active at this time.`;

  return (
    <>
      {/* Print styles */}
      <style>{`
        @media print {
          body { background: white !important; color: black !important; }
          .no-print { display: none !important; }
          .print-page { background: white !important; border: 1px solid #ddd !important; color: black !important; }
          .print-sub { color: #555 !important; }
          .print-main { color: black !important; }
          @page { margin: 1.5cm; }
        }
      `}</style>

      <div className="max-w-3xl mx-auto pb-20">

        {/* Screen header */}
        <div className="flex items-start justify-between mb-8 no-print">
          <div>
            <h1 className="text-2xl font-bold text-gray-900 dark:text-white">Board Report</h1>
            <p className="text-gray-500 dark:text-gray-400 text-sm mt-1">
              Plain-English security summary · {reportDate}
            </p>
          </div>
          <button
            onClick={() => window.print()}
            className="flex items-center gap-2 px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white text-sm rounded-lg transition-colors"
          >
            <Printer size={14} />
            Print / Save PDF
          </button>
        </div>

        {/* Print-only header */}
        <div className="hidden print:block mb-5">
          <div className="text-xl font-bold text-black">PathDefend — Board Security Report</div>
          <div className="text-sm text-gray-600 mt-0.5">{reportDate}</div>
          <hr className="mt-3 border-gray-300" />
        </div>

        {/* ── Section 1: Risk Level ── */}
        <section className="border border-gray-200 dark:border-gray-800 rounded-xl p-6 mb-5 print-page" style={{ background: "var(--surface)" }}>
          <div className="text-xs font-semibold text-gray-500 uppercase tracking-wider mb-4 print-sub">Overall Risk Level</div>
          <div className="flex items-start gap-6">
            <div className={`text-5xl font-bold tabular-nums ${band.color} print-main`}>
              {riskScore}<span className="text-2xl text-gray-500 dark:text-gray-600">/10</span>
            </div>
            <div className="flex-1 min-w-0">
              <div className={`text-lg font-bold mb-1 ${band.color} print-main`}>{band.level}</div>
              <p className="text-gray-700 dark:text-gray-300 text-sm print-sub mb-3">{band.verdict}</p>
              <div className="h-2.5 bg-gray-200 dark:bg-gray-800 rounded-full overflow-hidden">
                <div className={`h-full ${band.barColor} rounded-full`} style={{ width: `${scorePct}%` }} />
              </div>
            </div>
          </div>
          <p className="text-sm text-gray-600 dark:text-gray-400 mt-4 pt-4 border-t border-gray-200 dark:border-gray-700 print-sub">
            {openingLine}
          </p>
        </section>

        {/* ── Section 2: Findings ── */}
        {allFindings.length > 0 && (
          <section className="border border-gray-200 dark:border-gray-800 rounded-xl p-6 mb-5 print-page" style={{ background: "var(--surface)" }}>
            <div className="text-xs font-semibold text-gray-500 uppercase tracking-wider mb-5 print-sub">
              Security Findings — {allFindings.length} issue{allFindings.length !== 1 ? "s" : ""} detected
            </div>

            <div className="space-y-6">
              {allFindings.map((finding, i) => {
                const card = K12_LIBRARY[finding.pattern_id] ?? genericCard(finding.name, finding.severity);
                const badgeCls = SEV_BADGE[finding.severity] ?? SEV_BADGE.medium;
                const sevLabel = SEV_LABEL[finding.severity] ?? finding.severity;

                return (
                  <div key={finding.pattern_id + i} className="flex gap-4">
                    {/* Index */}
                    <div className="text-xl font-bold text-gray-400 dark:text-gray-600 w-7 pt-0.5 flex-shrink-0 print-sub">
                      {i + 1}
                    </div>

                    <div className="flex-1 min-w-0">
                      {/* Severity badge + pattern ID */}
                      <div className="flex items-center gap-2 flex-wrap mb-1.5">
                        <span className={`text-xs font-semibold px-2 py-0.5 rounded border ${badgeCls}`}>
                          {sevLabel}
                        </span>
                        <span className="text-xs text-gray-500 dark:text-gray-600 font-mono">{finding.pattern_id}</span>
                      </div>

                      {/* Title */}
                      <div className="text-gray-900 dark:text-white font-semibold text-sm mb-2 print-main">
                        {card.title}
                      </div>

                      {/* What */}
                      <p className="text-gray-600 dark:text-gray-400 text-sm mb-2 print-sub">{card.what}</p>

                      {/* Why it matters */}
                      <div className="border-l-2 border-blue-600/40 pl-3 mb-2">
                        <p className="text-gray-500 dark:text-gray-500 text-xs italic print-sub">{card.why}</p>
                      </div>

                      {/* Recommended action */}
                      <div className="flex items-start gap-2 mt-2">
                        <CheckCircle2 size={13} className="text-blue-400 mt-0.5 flex-shrink-0" />
                        <p className="text-gray-700 dark:text-gray-300 text-xs print-sub">{card.action}</p>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </section>
        )}

        {allFindings.length === 0 && (
          <section className="border border-gray-200 dark:border-gray-800 rounded-xl p-6 mb-5 print-page" style={{ background: "var(--surface)" }}>
            <div className="flex items-center gap-3">
              <Circle size={32} className="text-green-400" />
              <div>
                <div className="font-semibold text-gray-900 dark:text-white text-sm">No Active Attack Paths</div>
                <p className="text-gray-500 dark:text-gray-400 text-sm">No confirmed attack routes were found in the current scan data.</p>
              </div>
            </div>
          </section>
        )}

        {/* ── Section 3: Compliance ── */}
        <section className="border border-gray-200 dark:border-gray-800 rounded-xl p-6 mb-5 print-page" style={{ background: "var(--surface)" }}>
          <div className="text-xs font-semibold text-gray-500 uppercase tracking-wider mb-4 print-sub">Regulatory Compliance Status</div>
          <div className="grid grid-cols-2 gap-3">
            {compliance.map((item) => (
              <div key={item.name} className="flex items-start gap-3 p-3 rounded-lg border border-gray-200 dark:border-gray-700 bg-white/5 print:border-gray-200">
                <ComplianceIcon status={item.status} />
                <div>
                  <div className="text-gray-900 dark:text-white text-sm font-medium print-main">{item.name}</div>
                  <div className="text-gray-500 text-xs mt-0.5 print-sub">{item.note}</div>
                </div>
              </div>
            ))}
          </div>
          <p className="text-xs text-gray-500 dark:text-gray-600 mt-3 print-sub">
            Compliance status is derived from detected attack paths. This report does not constitute a formal compliance audit.
          </p>
        </section>

        {/* ── Section 4: At a Glance ── */}
        <section className="border border-gray-200 dark:border-gray-800 rounded-xl p-6 print-page" style={{ background: "var(--surface)" }}>
          <div className="text-xs font-semibold text-gray-500 uppercase tracking-wider mb-4 print-sub">Scan Summary</div>
          <div className="grid grid-cols-4 gap-4 text-center">
            {[
              { label: "Data Sources", value: totalScans },
              { label: "Assets Found", value: totalAssets || "—" },
              { label: "Critical Issues", value: criticalCount },
              { label: "Total Findings", value: allFindings.length },
            ].map(({ label, value }) => (
              <div key={label}>
                <div className="text-2xl font-bold text-gray-900 dark:text-white print-main">{value}</div>
                <div className="text-xs text-gray-500 mt-1 print-sub">{label}</div>
              </div>
            ))}
          </div>
        </section>

        {/* Print footer */}
        <div className="hidden print:block mt-6 pt-4 border-t border-gray-300">
          <p className="text-xs text-gray-500">
            Generated by PathDefend · {reportDate} · This report is confidential and intended for district leadership.
          </p>
        </div>
      </div>
    </>
  );
}
