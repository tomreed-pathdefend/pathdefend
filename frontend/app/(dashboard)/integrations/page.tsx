"use client";
import Link from "next/link";
import { Plug, Lock, BookOpen } from "lucide-react";

type ConnectorDef = {
  slug: string;
  name: string;
  description: string;
  category: string;
  authType: string;
  guideSlug?: string;
};

const CATEGORIES = [
  "Endpoint & MDM",
  "Vulnerability Management",
  "SIEM & Alerts",
  "Network & Firewall",
  "Identity & Access",
  "Cloud",
];

const CONNECTORS: ConnectorDef[] = [
  // Endpoint & MDM
  {
    slug: "defender_endpoint",
    name: "Microsoft Defender for Endpoint",
    description: "Pull managed device inventory and risk scores via Microsoft Graph API.",
    category: "Endpoint & MDM",
    authType: "OAuth2 — Azure App Registration",
    guideSlug: "microsoft-defender-endpoint",
  },
  {
    slug: "crowdstrike",
    name: "CrowdStrike Falcon",
    description: "Sync host inventory, detections, and network events via Falcon API.",
    category: "Endpoint & MDM",
    authType: "OAuth2 client credentials",
  },
  {
    slug: "sentinelone",
    name: "SentinelOne",
    description: "Pull agent inventory and threat events via SentinelOne Management API.",
    category: "Endpoint & MDM",
    authType: "API token",
  },
  {
    slug: "carbon_black",
    name: "Carbon Black",
    description: "Fetch device inventory and network connections via CBC REST API.",
    category: "Endpoint & MDM",
    authType: "API key + org key",
  },
  {
    slug: "sophos",
    name: "Sophos Central",
    description: "Sync managed endpoints and health status via Sophos Central API.",
    category: "Endpoint & MDM",
    authType: "OAuth2 client credentials",
  },
  {
    slug: "jamf",
    name: "Jamf Pro",
    description: "Pull Mac and iPad device inventory from Jamf Pro REST API.",
    category: "Endpoint & MDM",
    authType: "OAuth2 / Basic auth",
  },
  {
    slug: "intune",
    name: "Microsoft Intune",
    description: "Sync managed device inventory and compliance status via Graph API.",
    category: "Endpoint & MDM",
    authType: "OAuth2 — Azure App Registration",
    guideSlug: "microsoft-intune",
  },
  {
    slug: "chrome_management",
    name: "Google Chrome Management",
    description: "Pull Chromebook device inventory via Google Admin SDK.",
    category: "Endpoint & MDM",
    authType: "OAuth2 service account",
    guideSlug: "google-chrome-management",
  },
  {
    slug: "cortex_xdr",
    name: "Cortex XDR",
    description: "Fetch endpoint inventory and network events via Cortex XDR API.",
    category: "Endpoint & MDM",
    authType: "API key",
  },
  {
    slug: "panw_iot",
    name: "PANW IoT Security",
    description: "Pull OT/IoT device inventory and risk scores via IoT Security API.",
    category: "Endpoint & MDM",
    authType: "API key",
  },

  // Vulnerability Management
  {
    slug: "qualys",
    name: "Qualys VM",
    description: "Pull vulnerability detections per asset via VMDR API v2.",
    category: "Vulnerability Management",
    authType: "Basic auth",
  },
  {
    slug: "tenable",
    name: "Tenable / Nessus",
    description: "Sync asset vulnerabilities via Tenable.io or Tenable.sc REST API.",
    category: "Vulnerability Management",
    authType: "API key pair",
    guideSlug: "tenable",
  },
  {
    slug: "rapid7",
    name: "Rapid7 InsightVM",
    description: "Fetch asset vulnerabilities via InsightVM REST API.",
    category: "Vulnerability Management",
    authType: "Basic auth",
  },
  {
    slug: "defender_vuln",
    name: "Defender Vulnerability Management",
    description: "Pull CVE findings per device via Microsoft Graph Security API.",
    category: "Vulnerability Management",
    authType: "OAuth2 — Azure App Registration",
    guideSlug: "microsoft-defender-vuln",
  },

  // SIEM & Alerts
  {
    slug: "defender_alerts",
    name: "Microsoft Defender Alerts",
    description: "Stream security alerts via Microsoft Graph Security API.",
    category: "SIEM & Alerts",
    authType: "OAuth2 — Azure App Registration",
    guideSlug: "microsoft-defender-alerts",
  },
  {
    slug: "crowdstrike_detections",
    name: "CrowdStrike Detections",
    description: "Pull MITRE-mapped detections via Falcon Detections API.",
    category: "SIEM & Alerts",
    authType: "OAuth2 client credentials",
  },
  {
    slug: "sentinel",
    name: "Microsoft Sentinel",
    description: "Fetch incidents and alerts via Azure Sentinel REST API.",
    category: "SIEM & Alerts",
    authType: "OAuth2 — Azure App Registration",
  },
  {
    slug: "splunk",
    name: "Splunk",
    description: "Run saved searches and pull alert events via Splunk REST API.",
    category: "SIEM & Alerts",
    authType: "Token auth",
  },
  {
    slug: "cortex_xdr_alerts",
    name: "Cortex XDR Alerts",
    description: "Pull MITRE-mapped alerts via Cortex XDR Alerts API.",
    category: "SIEM & Alerts",
    authType: "API key",
  },

  // Network & Firewall
  {
    slug: "cisco_meraki",
    name: "Cisco Meraki",
    description: "Pull network traffic and event logs via Meraki Dashboard API.",
    category: "Network & Firewall",
    authType: "API key",
    guideSlug: "cisco-meraki",
  },
  {
    slug: "sonicwall",
    name: "SonicWall",
    description: "Fetch traffic logs via SonicOS REST Management API.",
    category: "Network & Firewall",
    authType: "Basic auth / API token",
  },
  {
    slug: "ubiquiti_unifi",
    name: "Ubiquiti UniFi",
    description: "Pull traffic and IDS/IPS events via UniFi Network Application API.",
    category: "Network & Firewall",
    authType: "Local API / UniFi Site Manager token",
  },
  {
    slug: "panorama",
    name: "Palo Alto Panorama",
    description: "Fetch firewall traffic logs via Panorama XML API.",
    category: "Network & Firewall",
    authType: "API key",
  },
  {
    slug: "fortigate",
    name: "FortiGate",
    description: "Pull traffic and UTM logs via FortiOS REST API.",
    category: "Network & Firewall",
    authType: "API token",
    guideSlug: "fortigate",
  },
  {
    slug: "vpc_flow",
    name: "AWS VPC Flow Logs",
    description: "Read flow logs from S3 or CloudWatch Logs via AWS SDK.",
    category: "Network & Firewall",
    authType: "IAM role (cross-account)",
  },
  {
    slug: "azure_nsg_flow",
    name: "Azure NSG Flow Logs",
    description: "Pull NSG flow logs from Storage Account or Event Hub.",
    category: "Network & Firewall",
    authType: "Service principal",
  },
  {
    slug: "gcp_vpc_flow",
    name: "GCP VPC Flow Logs",
    description: "Stream VPC flow logs via Cloud Logging API.",
    category: "Network & Firewall",
    authType: "Service account",
  },

  // Identity & Access
  {
    slug: "active_directory",
    name: "Active Directory",
    description: "Sync computer and user objects via LDAP or AD Graph API.",
    category: "Identity & Access",
    authType: "Service account (LDAP)",
    guideSlug: "active-directory",
  },
  {
    slug: "azure_ad",
    name: "Azure AD / Entra ID",
    description: "Pull users, devices, and sign-in logs via Microsoft Graph API.",
    category: "Identity & Access",
    authType: "OAuth2 — Azure App Registration",
    guideSlug: "azure-ad",
  },
  {
    slug: "okta",
    name: "Okta",
    description: "Sync users, groups, and system log events via Okta REST API.",
    category: "Identity & Access",
    authType: "API token / OAuth2",
  },
  {
    slug: "cisco_ise",
    name: "Cisco ISE",
    description: "Pull RADIUS authentication sessions via ISE REST API.",
    category: "Identity & Access",
    authType: "Basic auth (ERS API)",
  },
  {
    slug: "google_workspace",
    name: "Google Workspace",
    description: "Stream login audit events via Google Admin SDK Reports API.",
    category: "Identity & Access",
    authType: "OAuth2 service account",
    guideSlug: "google-workspace",
  },
  {
    slug: "okta_syslog",
    name: "Okta System Log",
    description: "Poll authentication and SSO events via Okta System Log API.",
    category: "Identity & Access",
    authType: "API token",
  },
  {
    slug: "windows_event_logon",
    name: "Windows Event Log",
    description: "Forward logon events via Windows Event Forwarding or SIEM export.",
    category: "Identity & Access",
    authType: "WEF / SIEM integration",
  },

  // Cloud
  {
    slug: "aws_security_hub",
    name: "AWS Security Hub",
    description: "Pull aggregated findings via Security Hub API.",
    category: "Cloud",
    authType: "IAM role (cross-account)",
  },
  {
    slug: "prisma_cloud",
    name: "Prisma Cloud",
    description: "Fetch cloud asset findings via Prisma Cloud CSPM API.",
    category: "Cloud",
    authType: "API key pair",
  },
];

const CATEGORY_COLORS: Record<string, string> = {
  "Endpoint & MDM":          "bg-blue-600/20 text-blue-400",
  "Vulnerability Management": "bg-red-600/20 text-red-400",
  "SIEM & Alerts":            "bg-orange-600/20 text-orange-400",
  "Network & Firewall":       "bg-green-600/20 text-green-400",
  "Identity & Access":        "bg-purple-600/20 text-purple-400",
  "Cloud":                    "bg-yellow-600/20 text-yellow-400",
};

export default function IntegrationsPage() {
  return (
    <div>
      <div className="flex items-start justify-between mb-8">
        <div>
          <h1 className="text-2xl font-bold text-gray-900 dark:text-white mb-1">Integrations</h1>
          <p className="text-gray-500 dark:text-gray-400 text-sm">
            Connect your security tools directly — PathDefend syncs daily and keeps your attack graph current.
          </p>
        </div>
        <span className="text-xs px-3 py-1.5 rounded-full border border-yellow-600/40 bg-yellow-600/10 text-yellow-400 font-medium mt-1">
          Coming in Phase 2
        </span>
      </div>

      {/* Phase 2 notice */}
      <div className="mb-8 rounded-xl border border-blue-600/20 bg-blue-600/5 px-5 py-4 text-sm text-blue-300 leading-relaxed">
        <strong className="text-gray-900 dark:text-white">API integrations are in development.</strong>{" "}
        In the meantime, use the{" "}
        <a href="/scans" className="underline hover:text-gray-900 dark:hover:text-white">Scans</a> page to upload
        CSV/JSON exports from any of these tools — PathDefend supports 41 parsers across 18 vendors today.
        API connectors will replace manual uploads and keep your graph current automatically.
      </div>

      {CATEGORIES.map((category) => {
        const connectors = CONNECTORS.filter((c) => c.category === category);
        if (!connectors.length) return null;
        return (
          <div key={category} className="mb-10">
            <h2 className="text-sm font-semibold text-gray-500 dark:text-gray-400 uppercase tracking-wider mb-4">
              {category}
            </h2>
            <div className="grid md:grid-cols-2 xl:grid-cols-3 gap-4">
              {connectors.map((c) => (
                <div
                  key={c.slug}
                  className="border border-gray-200 dark:border-gray-800 rounded-xl p-5 flex flex-col hover:border-gray-700 transition-colors"
                  style={{ background: "var(--surface)" }}
                >
                  <div className="flex items-center justify-between mb-3">
                    <div className="flex items-center gap-2">
                      <div className="w-8 h-8 rounded-lg bg-white dark:bg-gray-800 flex items-center justify-center">
                        <Plug size={14} className="text-gray-500 dark:text-gray-400" />
                      </div>
                      {c.guideSlug && (
                        <span className="text-xs px-2 py-0.5 rounded font-semibold bg-emerald-600/20 text-emerald-400">
                          K-12 Priority
                        </span>
                      )}
                    </div>
                    <span className={`text-xs px-2 py-0.5 rounded font-semibold ${CATEGORY_COLORS[c.category] ?? ""}`}>
                      {c.category}
                    </span>
                  </div>

                  <h3 className="font-semibold text-gray-900 dark:text-white text-sm mb-1">{c.name}</h3>
                  <p className="text-xs text-gray-500 leading-relaxed flex-1 mb-4">{c.description}</p>

                  <div className="text-xs text-gray-500 dark:text-gray-600 mb-4">
                    Auth: <span className="text-gray-500">{c.authType}</span>
                  </div>

                  <div className="flex gap-2">
                    <button
                      disabled
                      className="flex items-center justify-center gap-2 py-2 rounded-lg text-xs font-medium border border-gray-300 dark:border-gray-700 text-gray-500 dark:text-gray-600 cursor-not-allowed flex-1"
                    >
                      <Lock size={11} />
                      Connect — Coming Soon
                    </button>
                    {c.guideSlug && (
                      <Link
                        href={`/integrations/guide/${c.guideSlug}`}
                        className="flex items-center justify-center gap-1.5 py-2 px-3 rounded-lg text-xs font-medium border border-blue-600/40 text-blue-400 hover:bg-blue-600/10 transition-colors"
                      >
                        <BookOpen size={11} />
                        Setup Guide
                      </Link>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>
        );
      })}
    </div>
  );
}
