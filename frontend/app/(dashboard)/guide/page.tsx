"use client";
import { useState, useEffect, useCallback } from "react";
import Link from "next/link";
import {
  CheckCircle2, Circle, ChevronDown, ChevronRight,
  Upload, Copy, Check, Zap, Network, ShieldAlert, Users, Cpu,
  AlertTriangle, ArrowRight, GitBranch
} from "lucide-react";
import { api, type Scan } from "@/lib/api";

// ─── Step definitions ──────────────────────────────────────────────────────

type Step = {
  id: string;
  parsers: string[];            // any of these counts as "done"
  title: string;
  tool: string;
  icon: React.ReactNode;
  tier: string;
  tierColor: string;
  unlocks: string;
  portalPath: string;
  instructions: string[];
  commands?: { label: string; code: string }[];
  note?: string;
  critical?: boolean;           // "unlocks attack paths" callout
};

const STEPS: Step[] = [
  {
    id: "defender_endpoint",
    parsers: ["defender_endpoint"],
    title: "Defender Device Inventory",
    tool: "Microsoft Defender for Endpoint",
    icon: <Cpu size={18} />,
    tier: "Tier 1 — Asset Discovery",
    tierColor: "text-blue-400",
    unlocks: "All your endpoints appear as nodes in the attack graph",
    portalPath: "security.microsoft.com → Reports → Device inventory → Export",
    instructions: [
      "Go to security.microsoft.com and sign in as a Global Reader or Security Reader.",
      'Navigate to "Reports" → "Device inventory" (or search "Device inventory" in the top bar).',
      'Click "Export" (top right). Select CSV format.',
      'The file will download as MachineInfo.csv or similar. Upload it here.',
    ],
    note: "Exporting usually takes 30–90 seconds. Files up to 200 MB are supported.",
  },
  {
    id: "defender_vuln",
    parsers: ["defender_vuln"],
    title: "Defender Vulnerability Management",
    tool: "Microsoft Defender Vulnerability Management",
    icon: <ShieldAlert size={18} />,
    tier: "Tier 2 — CVE Exposure",
    tierColor: "text-orange-400",
    unlocks: "CVEs mapped to each device — severity scoring and KEV flags activate",
    portalPath: "security.microsoft.com → Vulnerability management → Weaknesses → Export",
    instructions: [
      "Go to security.microsoft.com.",
      'Navigate to "Vulnerability management" → "Weaknesses".',
      'Click "Export to CSV". The file is named something like WeaknessExport.csv.',
      'Upload it here with the "Defender Vuln. Mgmt" parser selected.',
    ],
  },
  {
    id: "defender_alerts",
    parsers: ["defender_alerts"],
    title: "Defender Alerts",
    tool: "Microsoft Defender — Alert Queue",
    icon: <AlertTriangle size={18} />,
    tier: "Tier 3 — Active Threat Signals",
    tierColor: "text-yellow-400",
    unlocks: "MITRE ATT&CK technique detections shown per asset in the Alerts page",
    portalPath: "security.microsoft.com → Incidents & alerts → Alerts → Export",
    instructions: [
      "Go to security.microsoft.com.",
      'Navigate to "Incidents & alerts" → "Alerts".',
      "Set the time range to Last 30 days (or All time for a first import).",
      'Click "Export". Download and upload here.',
    ],
  },
  {
    id: "network",
    parsers: ["cisco_meraki", "fortigate", "sonicwall", "ubiquiti_unifi"],
    title: "Network Topology — Meraki or FortiGate",
    tool: "Cisco Meraki · FortiGate · SonicWall · Ubiquiti UniFi",
    icon: <Network size={18} />,
    tier: "Tier 4 — Attack Path Engine",
    tierColor: "text-green-400",
    unlocks: "UNLOCKS ATTACK PATHS — network flows become edges in the graph",
    portalPath: "See instructions below for your firewall/switch vendor",
    instructions: [],
    critical: true,
    note: "This is the most important step. Without network topology, the graph has nodes but no edges — attack path traversal cannot run.",
  },
  {
    id: "active_directory",
    parsers: ["active_directory"],
    title: "Active Directory — Computer Objects",
    tool: "Active Directory (on-premises)",
    icon: <Users size={18} />,
    tier: "Tier 5 — Identity Context",
    tierColor: "text-purple-400",
    unlocks: "On-prem servers and workstations appear with OU and OS data",
    portalPath: "Run PowerShell on a Domain Controller",
    instructions: [
      "Open PowerShell on a Domain Controller (or any machine with RSAT).",
      "Run the export command below.",
      "Upload the resulting CSV here with 'Active Directory' selected.",
    ],
    commands: [
      {
        label: "Export Computer Objects",
        code: `Get-ADComputer -Filter * -Properties Name,OperatingSystem,IPv4Address,DistinguishedName,Enabled,LastLogonDate | Select-Object Name,OperatingSystem,IPv4Address,DistinguishedName,Enabled,LastLogonDate | Export-Csv -Path "$env:USERPROFILE\\Desktop\\AD_Computers.csv" -NoTypeInformation`,
      },
      {
        label: "Export User Accounts (optional)",
        code: `Get-ADUser -Filter * -Properties SamAccountName,EmailAddress,Title,Department,Enabled,LastLogonDate | Select-Object SamAccountName,EmailAddress,Title,Department,Enabled,LastLogonDate | Export-Csv -Path "$env:USERPROFILE\\Desktop\\AD_Users.csv" -NoTypeInformation`,
      },
    ],
  },
];

// Sub-steps for the network topology step
const NETWORK_OPTIONS = [
  {
    id: "cisco_meraki",
    label: "Cisco Meraki",
    instructions: [
      'Log in to dashboard.meraki.com.',
      'Go to "Network-wide" → "Event log".',
      'Filter: Event type = "Firewall" or "Flow". Time range: last 7 days.',
      'Click "Export" (CSV). Upload here with "Cisco Meraki" selected.',
    ],
  },
  {
    id: "fortigate",
    label: "FortiGate",
    instructions: [
      'Log in to your FortiGate management console.',
      'Go to Log & Report → Forward Traffic.',
      'Set time filter to last 7 days. Click "Download" → CSV.',
      'Upload here with "FortiGate" selected.',
    ],
  },
  {
    id: "sonicwall",
    label: "SonicWall",
    instructions: [
      'Log in to your SonicWall management console.',
      'Navigate to Log → View. Export connection logs as CSV.',
      'Upload here with "SonicWall" selected.',
    ],
  },
  {
    id: "ubiquiti_unifi",
    label: "Ubiquiti UniFi",
    instructions: [
      'Log in to your UniFi controller.',
      'Go to Insights → Traffic Statistics. Export as CSV.',
      'Upload here with "Ubiquiti UniFi" selected.',
    ],
  },
];

// ─── Helpers ───────────────────────────────────────────────────────────────

function CopyButton({ code }: { code: string }) {
  const [copied, setCopied] = useState(false);
  function copy() {
    navigator.clipboard.writeText(code).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    });
  }
  return (
    <button
      onClick={copy}
      className="absolute top-2 right-2 p-1.5 rounded text-gray-500 hover:text-gray-900 dark:hover:text-white hover:bg-gray-700 transition-colors"
      title="Copy"
    >
      {copied ? <Check size={13} className="text-green-400" /> : <Copy size={13} />}
    </button>
  );
}

// ─── Main page ─────────────────────────────────────────────────────────────

export default function GuidePage() {
  const [scans, setScans] = useState<Scan[]>([]);
  const [loading, setLoading] = useState(true);
  const [openStep, setOpenStep] = useState<string | null>("defender_endpoint");
  const [openNetworkOption, setOpenNetworkOption] = useState<string | null>(null);

  useEffect(() => {
    api.getScans()
      .then((data) => setScans(data.filter((s) => s.status === "completed")))
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  const uploadedParsers = new Set(scans.map((s) => s.config?.parser).filter(Boolean));

  const isDone = useCallback(
    (step: Step) => step.parsers.some((p) => uploadedParsers.has(p)),
    [uploadedParsers]
  );

  const completedCount = STEPS.filter(isDone).length;
  const hasNetworkTopo = STEPS.find((s) => s.id === "network");
  const attackPathsUnlocked = hasNetworkTopo ? isDone(hasNetworkTopo) : false;

  return (
    <div className="p-6 max-w-3xl mx-auto">

      {/* Header */}
      <div className="mb-8">
        <h1 className="text-2xl font-bold text-gray-900 dark:text-white mb-2">Setup Guide</h1>
        <p className="text-gray-500 dark:text-gray-400 text-sm">
          Follow these steps to connect your security tools and build your first attack graph.
          Each step takes about 5 minutes.
        </p>
      </div>

      {/* Progress bar */}
      <div className="border border-gray-200 dark:border-gray-800 rounded-xl p-5 mb-6" style={{ background: "var(--surface)" }}>
        <div className="flex items-center justify-between mb-3">
          <span className="text-sm text-gray-500 dark:text-gray-400">
            {loading ? "Loading progress..." : `${completedCount} of ${STEPS.length} steps complete`}
          </span>
          {attackPathsUnlocked && (
            <span className="flex items-center gap-1.5 text-xs text-green-400 font-medium">
              <GitBranch size={13} /> Attack paths active
            </span>
          )}
        </div>
        <div className="w-full bg-white dark:bg-gray-800 rounded-full h-2">
          <div
            className="bg-blue-500 h-2 rounded-full transition-all duration-500"
            style={{ width: loading ? "0%" : `${(completedCount / STEPS.length) * 100}%` }}
          />
        </div>
      </div>

      {/* Attack paths callout — shown until network step is done */}
      {!loading && !attackPathsUnlocked && (
        <div className="flex items-start gap-3 border border-yellow-600/30 bg-yellow-600/5 rounded-xl p-4 mb-6">
          <Zap size={16} className="text-yellow-400 flex-shrink-0 mt-0.5" />
          <div>
            <p className="text-sm text-yellow-300 font-medium">Attack paths need network topology</p>
            <p className="text-xs text-yellow-400/70 mt-0.5">
              Complete step 4 (Meraki, FortiGate, or another firewall) to activate path traversal.
              Steps 1–3 populate asset and CVE data — already useful on their own.
            </p>
          </div>
        </div>
      )}

      {/* Steps */}
      <div className="space-y-3">
        {STEPS.map((step) => {
          const done = isDone(step);
          const open = openStep === step.id;

          return (
            <div
              key={step.id}
              className={`border rounded-xl overflow-hidden transition-colors ${
                done
                  ? "border-green-600/30 bg-green-600/5"
                  : step.critical
                  ? "border-yellow-600/30"
                  : "border-gray-200 dark:border-gray-800"
              }`}
              style={done || step.critical ? {} : { background: "var(--surface)" }}
            >
              {/* Step header */}
              <button
                onClick={() => setOpenStep(open ? null : step.id)}
                className="w-full flex items-center gap-4 px-5 py-4 text-left hover:bg-white/5 transition-colors"
              >
                {/* Status icon */}
                <span className="flex-shrink-0">
                  {done ? (
                    <CheckCircle2 size={20} className="text-green-400" />
                  ) : (
                    <Circle size={20} className="text-gray-500 dark:text-gray-600" />
                  )}
                </span>

                {/* Icon + title */}
                <span className={`flex-shrink-0 ${done ? "text-green-400" : "text-gray-500 dark:text-gray-400"}`}>
                  {step.icon}
                </span>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className={`text-sm font-medium ${done ? "text-gray-900 dark:text-white" : "text-gray-200"}`}>
                      {step.title}
                    </span>
                    {step.critical && !done && (
                      <span className="text-xs bg-yellow-600/20 text-yellow-400 border border-yellow-600/30 px-2 py-0.5 rounded-full font-medium">
                        Required for attack paths
                      </span>
                    )}
                    {done && (
                      <span className="text-xs bg-green-600/20 text-green-400 px-2 py-0.5 rounded-full">
                        Done
                      </span>
                    )}
                  </div>
                  <p className={`text-xs mt-0.5 ${done ? "text-green-400/70" : step.critical ? "text-yellow-400/70" : "text-gray-500"}`}>
                    {step.unlocks}
                  </p>
                </div>

                {/* Tier label */}
                <span className={`text-xs font-medium flex-shrink-0 hidden sm:block ${step.tierColor}`}>
                  {step.tier.split(" — ")[0]}
                </span>

                {/* Chevron */}
                <span className="text-gray-500 dark:text-gray-600 flex-shrink-0">
                  {open ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
                </span>
              </button>

              {/* Expanded instructions */}
              {open && (
                <div className="px-5 pb-5 border-t border-gray-200 dark:border-gray-800/50">
                  <div className="pt-4 space-y-4">
                    <div className="flex items-center gap-2">
                      <span className={`text-xs font-semibold uppercase tracking-wide ${step.tierColor}`}>{step.tier}</span>
                    </div>

                    {/* Portal path */}
                    {step.id !== "network" && (
                      <div className="text-xs text-gray-500 dark:text-gray-400 bg-gray-50 dark:bg-gray-900 border border-gray-300 dark:border-gray-700 rounded-lg px-4 py-2.5">
                        <span className="text-gray-500 dark:text-gray-600">Portal: </span>
                        <span className="text-gray-700 dark:text-gray-300 font-mono">{step.portalPath}</span>
                      </div>
                    )}

                    {/* Standard instructions */}
                    {step.instructions.length > 0 && (
                      <ol className="space-y-2">
                        {step.instructions.map((inst, i) => (
                          <li key={i} className="flex items-start gap-2.5 text-sm text-gray-700 dark:text-gray-300">
                            <span className="flex-shrink-0 w-5 h-5 rounded-full bg-white dark:bg-gray-800 border border-gray-300 dark:border-gray-700 text-xs flex items-center justify-center text-gray-500 mt-0.5">
                              {i + 1}
                            </span>
                            {inst}
                          </li>
                        ))}
                      </ol>
                    )}

                    {/* PowerShell commands */}
                    {step.commands && step.commands.map((cmd) => (
                      <div key={cmd.label}>
                        <p className="text-xs text-gray-500 mb-1.5">{cmd.label}</p>
                        <div className="relative">
                          <pre className="text-xs bg-gray-950 border border-gray-200 dark:border-gray-800 rounded-lg p-3 pr-10 text-green-300 font-mono overflow-x-auto whitespace-pre-wrap leading-relaxed">
                            {cmd.code}
                          </pre>
                          <CopyButton code={cmd.code} />
                        </div>
                      </div>
                    ))}

                    {/* Network sub-options */}
                    {step.id === "network" && (
                      <div className="space-y-3">
                        <p className="text-sm text-gray-700 dark:text-gray-300">Choose your network device:</p>
                        {NETWORK_OPTIONS.map((opt) => {
                          const optDone = uploadedParsers.has(opt.id);
                          const optOpen = openNetworkOption === opt.id;
                          return (
                            <div
                              key={opt.id}
                              className={`border rounded-lg overflow-hidden ${optDone ? "border-green-600/30" : "border-gray-300 dark:border-gray-700"}`}
                            >
                              <button
                                onClick={() => setOpenNetworkOption(optOpen ? null : opt.id)}
                                className="w-full flex items-center gap-3 px-4 py-3 text-left hover:bg-gray-800/40 transition-colors"
                              >
                                {optDone
                                  ? <CheckCircle2 size={15} className="text-green-400 flex-shrink-0" />
                                  : <Circle size={15} className="text-gray-500 dark:text-gray-600 flex-shrink-0" />
                                }
                                <span className="text-sm text-gray-200 flex-1">{opt.label}</span>
                                {optDone && <span className="text-xs text-green-400">Uploaded</span>}
                                {optOpen ? <ChevronDown size={14} className="text-gray-500" /> : <ChevronRight size={14} className="text-gray-500" />}
                              </button>
                              {optOpen && (
                                <div className="px-4 pb-4 border-t border-gray-200 dark:border-gray-800 pt-3 space-y-2">
                                  <ol className="space-y-2">
                                    {opt.instructions.map((inst, i) => (
                                      <li key={i} className="flex items-start gap-2.5 text-sm text-gray-700 dark:text-gray-300">
                                        <span className="flex-shrink-0 w-5 h-5 rounded-full bg-white dark:bg-gray-800 border border-gray-300 dark:border-gray-700 text-xs flex items-center justify-center text-gray-500 mt-0.5">
                                          {i + 1}
                                        </span>
                                        {inst}
                                      </li>
                                    ))}
                                  </ol>
                                </div>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    )}

                    {/* Note */}
                    {step.note && (
                      <p className="text-xs text-gray-500 italic">{step.note}</p>
                    )}

                    {/* Upload CTA */}
                    {!done && (
                      <Link
                        href="/scans"
                        className="inline-flex items-center gap-2 bg-blue-600 hover:bg-blue-500 text-white text-sm font-medium px-4 py-2 rounded-lg transition-colors"
                      >
                        <Upload size={14} /> Upload file to Scans
                        <ArrowRight size={14} />
                      </Link>
                    )}
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* What's next after all steps */}
      {!loading && completedCount === STEPS.length && (
        <div className="mt-6 border border-blue-600/30 bg-blue-600/5 rounded-xl p-5 text-center">
          <CheckCircle2 size={24} className="text-blue-400 mx-auto mb-3" />
          <p className="text-gray-900 dark:text-white font-semibold mb-1">Setup complete</p>
          <p className="text-sm text-gray-500 dark:text-gray-400 mb-4">Your attack graph is fully populated. Explore your results below.</p>
          <div className="flex items-center justify-center gap-3 flex-wrap">
            <Link href="/attack-paths" className="inline-flex items-center gap-2 bg-blue-600 hover:bg-blue-500 text-white text-sm font-medium px-4 py-2 rounded-lg transition-colors">
              <GitBranch size={14} /> View Attack Paths
            </Link>
            <Link href="/vulnerabilities" className="inline-flex items-center gap-2 border border-gray-300 dark:border-gray-700 hover:border-gray-500 text-gray-700 dark:text-gray-300 hover:text-gray-900 dark:hover:text-white text-sm font-medium px-4 py-2 rounded-lg transition-colors">
              <ShieldAlert size={14} /> Vulnerabilities
            </Link>
            <Link href="/dashboard" className="inline-flex items-center gap-2 border border-gray-300 dark:border-gray-700 hover:border-gray-500 text-gray-700 dark:text-gray-300 hover:text-gray-900 dark:hover:text-white text-sm font-medium px-4 py-2 rounded-lg transition-colors">
              Dashboard
            </Link>
          </div>
        </div>
      )}

      {/* Footer tip */}
      {!loading && completedCount < STEPS.length && (
        <p className="text-center text-xs text-gray-500 dark:text-gray-600 mt-6">
          Steps 1–3 give you asset and vulnerability data immediately. Step 4 activates attack path traversal.
          Steps can be done in any order and repeated monthly to keep data fresh.
        </p>
      )}
    </div>
  );
}
