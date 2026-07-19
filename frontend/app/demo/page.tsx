import Link from "next/link";
import LogoMark from "@/components/ui/LogoMark";
import { Shield, GitBranch, AlertTriangle, Monitor, ChevronRight, Lock, Wifi, Server, Laptop, Database } from "lucide-react";
import styles from "./demo.module.css";
import { linkifyCVEs, nvdUrl } from "@/lib/cve";

// ── Static Lakewood Unified School District data ──────────────────────────────
// TODO: Replace with live API calls to the Lakewood AI tenant once rebuilt.

const STATS = [
  { label: "Attack Paths", value: "4", icon: GitBranch, color: "#ef4444", bg: "rgba(239,68,68,.12)" },
  { label: "Critical Paths", value: "2", icon: AlertTriangle, color: "#f97316", bg: "rgba(249,115,22,.12)" },
  { label: "Devices Monitored", value: "1,986", icon: Monitor, color: "#22c55e", bg: "rgba(34,197,94,.12)" },
  { label: "Scans This Week", value: "5", icon: Shield, color: "#3b82f6", bg: "rgba(59,130,246,.12)" },
];

const INVESTIGATIONS = [
  {
    rank: 1,
    title: "Student VLAN can reach SIS server via SMB (port 445)",
    detail: "CVE-2023-46604 · CVSS 9.8 · Meraki + Tenable · sis-server-01.lusd.local",
    severity: "CRITICAL",
    fix: "Block port 445 between student VLAN (10.10.0.0/16) and server VLAN (10.20.0.0/16) in Meraki firewall policy.",
  },
  {
    rank: 2,
    title: "Domain Controller exposed via unpatched staff endpoint",
    detail: "CVE-2023-23397 · CVSS 9.8 · Active Directory + Defender · staff-laptop-042",
    severity: "CRITICAL",
    fix: "Patch CVE-2023-23397 on all Windows endpoints. 47 unpatched devices identified in Defender export.",
  },
  {
    rank: 3,
    title: "Vendor remote access path to internal network",
    detail: "Meraki policy gap · vendor-vpn-gateway → sis-server-01.lusd.local · 2 hops",
    severity: "HIGH",
    fix: "Restrict vendor VPN to specific IPs and required ports only. Current policy allows unrestricted LAN access.",
  },
  {
    rank: 4,
    title: "18 Chromebooks offline 45+ days — unmanaged",
    detail: "Google Admin · possible lost or stolen devices · last seen: 2026-05-12",
    severity: "MEDIUM",
    fix: "Remotely wipe or disable in Google Admin. Re-enroll before granting network access if recovered.",
  },
  {
    rank: 5,
    title: "3 stale admin accounts — 90+ days inactive",
    detail: "Active Directory · svc_print_admin, j.torres.admin, backup_svc · last login: Jan 2026",
    severity: "MEDIUM",
    fix: "Disable or remove these accounts. Stale admin accounts are a common lateral movement enabler.",
  },
];

const ATTACK_PATHS = [
  {
    id: "AP-K12-001",
    title: "Staff Phishing → Active Directory Takeover",
    severity: "critical",
    severityLabel: "CRITICAL",
    description: "A phishing email harvests staff credentials. CVE-2023-23397 on an unpatched Windows endpoint enables lateral movement to the Domain Controller, giving the attacker administrative access to all district systems including FERPA-protected student records.",
    hops: [
      { icon: Laptop, label: "staff-laptop-042", sub: "CVE-2023-23397 · CVSS 9.8", color: "#ef4444" },
      { icon: Server, label: "dc-01.lusd.local", sub: "Domain Controller · AD admin", color: "#f97316" },
      { icon: Database, label: "student-records-db", sub: "FERPA data · 42,000 records", color: "#ef4444" },
    ],
    cves: ["CVE-2023-23397 (CVSS 9.8)"],
    sources: ["Microsoft Defender", "Active Directory"],
    remediation: "Patch CVE-2023-23397 on all Windows endpoints (47 affected). Enable MFA on all admin accounts. Segment DC from general staff network.",
    badge: "Most common K-12 path",
  },
  {
    id: "AP-K12-002",
    title: "Vendor VPN → PowerSchool SIS Database",
    severity: "critical",
    severityLabel: "CRITICAL",
    description: "A third-party vendor has VPN access with unrestricted LAN privileges. Combined with CVE-2023-46604 on the SIS server, an attacker with vendor credentials can reach the PowerSchool database directly — the exact pattern from the December 2024 breach affecting 60M+ student records.",
    hops: [
      { icon: Wifi, label: "vendor-vpn-gateway", sub: "Unrestricted LAN access", color: "#f97316" },
      { icon: Server, label: "sis-server-01.lusd.local", sub: "CVE-2023-46604 · CVSS 9.8", color: "#ef4444" },
      { icon: Database, label: "PowerSchool DB", sub: "60M+ record breach pattern", color: "#ef4444" },
    ],
    cves: ["CVE-2023-46604 (CVSS 9.8)"],
    sources: ["Meraki", "Tenable"],
    remediation: "Patch CVE-2023-46604 immediately. Restrict vendor VPN to specific IPs and required ports. Enable firewall logging on all vendor traffic.",
    badge: "PowerSchool breach pattern",
  },
  {
    id: "AP-K12-003",
    title: "Unpatched Internet-Facing Server → Ransomware",
    severity: "high",
    severityLabel: "HIGH",
    description: "sis-server-01.lusd.local is internet-facing with CVE-2023-46604 unpatched — a remote code execution vulnerability with CVSS 9.8. An external attacker can exploit this to deploy ransomware across the district network with no credential theft required.",
    hops: [
      { icon: Wifi, label: "Internet", sub: "No authentication required", color: "#f97316" },
      { icon: Server, label: "sis-server-01.lusd.local", sub: "CVE-2023-46604 · RCE · internet-facing", color: "#ef4444" },
      { icon: Lock, label: "Ransomware deployment", sub: "Full district network at risk", color: "#ef4444" },
    ],
    cves: ["CVE-2023-46604 (CVSS 9.8)"],
    sources: ["Tenable", "Meraki"],
    remediation: "Patch CVE-2023-46604. Remove internet exposure — SIS servers should not be directly internet-facing. Place behind a reverse proxy with WAF.",
    badge: "Internet-exposed RCE",
  },
  {
    id: "AP-K12-004",
    title: "Student Chromebook → Server VLAN Pivot",
    severity: "high",
    severityLabel: "HIGH",
    description: "The Meraki firewall allows unrestricted traffic from the student VLAN (10.10.0.0/16) to the server VLAN (10.20.0.0/16) on port 445. A compromised student Chromebook — or a student probing the network — can reach file servers and the SIS server directly.",
    hops: [
      { icon: Laptop, label: "student-chromebook-*", sub: "Student VLAN · 1,400 devices", color: "#f97316" },
      { icon: Wifi, label: "Meraki firewall gap", sub: "Port 445 allowed across VLANs", color: "#f97316" },
      { icon: Server, label: "Server VLAN", sub: "File servers + SIS reachable", color: "#ef4444" },
    ],
    cves: [],
    sources: ["Meraki", "Google Admin"],
    remediation: "Add Meraki deny rule: block all from VLAN 10.10.0.0/16 to VLAN 10.20.0.0/16 port 445. Allow only specific ports required for classroom tools.",
    badge: "Flat network risk",
  },
];

function SeverityBadge({ sev }: { sev: string }) {
  const map: Record<string, { bg: string; color: string }> = {
    CRITICAL: { bg: "rgba(239,68,68,.15)",  color: "#fca5a5" },
    HIGH:     { bg: "rgba(249,115,22,.15)", color: "#fdba74" },
    MEDIUM:   { bg: "rgba(234,179,8,.15)",  color: "#fde047" },
  };
  const s = map[sev] ?? { bg: "rgba(100,116,139,.15)", color: "#94a3b8" };
  return (
    <span style={{
      background: s.bg, color: s.color,
      fontSize: "10px", fontWeight: 800, padding: "3px 9px",
      borderRadius: "999px", whiteSpace: "nowrap", letterSpacing: ".04em",
    }}>
      {sev}
    </span>
  );
}

export default function DemoPage() {
  return (
    <div className={styles.page}>

      {/* ── NAV ── */}
      <nav className={styles.nav}>
        <Link href="/" style={{ textDecoration: "none", display: "flex", alignItems: "center", gap: "10px" }}>
          <LogoMark size={28} />
          <span style={{ fontWeight: 700, fontSize: "18px", lineHeight: 1 }}><span style={{ color: "#93c5fd" }}>Path</span><span style={{ color: "#ffffff" }}>Defend</span></span>
        </Link>
        <div className={styles.navRight}>
          <Link href="/login" className={styles.navSignin}>Sign In</Link>
          <Link href="/register" className={styles.navCta}>Start Free Trial →</Link>
        </div>
      </nav>

      {/* ── DEMO BANNER ── */}
      <div className={styles.banner}>
        <span className={styles.bannerDot} />
        <span>
          You&apos;re exploring <strong>Lakewood Unified School District</strong> — a sample K-12 district with real attack paths. No sign-up required.
        </span>
        <Link href="/register" className={styles.bannerCta}>See your district&apos;s attack paths →</Link>
      </div>

      {/* ── DASHBOARD SHELL ── */}
      <div className={styles.shell}>

        {/* District header */}
        <div className={styles.districtHeader}>
          <div>
            <div className={styles.districtEyebrow}>Sample District · Read-only</div>
            <h1 className={styles.districtName}>Lakewood Unified School District</h1>
            <div className={styles.districtMeta}>
              580 Windows endpoints · 1,400 Chromebooks · 6 servers · 420 staff · Last scan: Monday 6:00 AM
            </div>
          </div>
          <Link href="/register" className={styles.uploadBtn}>Upload your district&apos;s data →</Link>
        </div>

        {/* Stats */}
        <div className={styles.statsGrid}>
          {STATS.map(({ label, value, icon: Icon, color, bg }) => (
            <div key={label} className={styles.statCard}>
              <div className={styles.statIcon} style={{ background: bg }}>
                <Icon size={18} color={color} />
              </div>
              <div className={styles.statValue}>{value}</div>
              <div className={styles.statLabel}>{label}</div>
            </div>
          ))}
        </div>

        {/* Two-column: morning brief + path list */}
        <div className={styles.twoCol}>

          <div className={styles.card}>
            <div className={styles.cardHeader}>
              <span className={styles.cardTitle}>🛡 Monday Morning Brief</span>
              <span className={styles.cardSub}>Fix these first</span>
            </div>
            <div className={styles.invList}>
              {INVESTIGATIONS.map((inv) => {
                const rankBg =
                  inv.rank <= 2 ? "rgba(239,68,68,.15)"
                  : inv.rank === 3 ? "rgba(249,115,22,.15)"
                  : "rgba(234,179,8,.15)";
                const rankColor =
                  inv.rank <= 2 ? "#fca5a5"
                  : inv.rank === 3 ? "#fdba74"
                  : "#fde047";
                return (
                  <div key={inv.rank} className={styles.invItem}>
                    <div className={styles.invRank} style={{ background: rankBg, color: rankColor }}>
                      {inv.rank}
                    </div>
                    <div className={styles.invContent}>
                      <div className={styles.invTitle}>{inv.title}</div>
                      <div className={styles.invDetail}>{linkifyCVEs(inv.detail, styles.cveLink)}</div>
                      <div className={styles.invFix}>→ {inv.fix}</div>
                    </div>
                    <SeverityBadge sev={inv.severity} />
                  </div>
                );
              })}
            </div>
          </div>

          <div className={styles.card}>
            <div className={styles.cardHeader}>
              <span className={styles.cardTitle}>Attack Paths Detected</span>
              <span className={styles.cardSub}>4 of 4 K-12 paths active</span>
            </div>
            <div className={styles.pathList}>
              {ATTACK_PATHS.map((ap) => (
                <div key={ap.id} className={styles.pathItem}>
                  <div className={styles.pathItemTop}>
                    <span className={styles.pathId}>{ap.id}</span>
                    <SeverityBadge sev={ap.severityLabel} />
                  </div>
                  <div className={styles.pathTitle}>{ap.title}</div>
                  <div className={styles.sourceTags}>
                    {ap.sources.map((s) => (
                      <span key={s} className={styles.sourceTag}>{s}</span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </div>

        </div>

        {/* Attack path detail */}
        <div className={styles.sectionLabel}>Attack Path Detail</div>
        <div className={styles.pathCards}>
          {ATTACK_PATHS.map((ap) => (
            <div key={ap.id} className={styles.pathCard}
              style={{ borderColor: ap.severity === "critical" ? "rgba(239,68,68,.3)" : "rgba(249,115,22,.25)" }}
            >
              <div className={styles.pathCardTop}>
                <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
                  <span className={styles.pathId}>{ap.id}</span>
                  <span className={styles.pathBadge}
                    style={{
                      background: ap.severity === "critical" ? "rgba(239,68,68,.12)" : "rgba(249,115,22,.12)",
                      color: ap.severity === "critical" ? "#fca5a5" : "#fdba74",
                    }}
                  >{ap.badge}</span>
                </div>
                <SeverityBadge sev={ap.severityLabel} />
              </div>

              <h3 className={styles.pathCardTitle}>{ap.title}</h3>
              <p className={styles.pathCardDesc}>{linkifyCVEs(ap.description, styles.cveLink)}</p>

              {/* Hop chain */}
              <div className={styles.hopChain}>
                {ap.hops.map((hop, i) => (
                  <div key={i} style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                    <div className={styles.hopNode}
                      style={{ borderColor: hop.color + "55", background: hop.color + "18" }}
                    >
                      <hop.icon size={14} color={hop.color} style={{ flexShrink: 0 }} />
                      <div>
                        <div className={styles.hopLabel}>{hop.label}</div>
                        <div className={styles.hopSub}>{linkifyCVEs(hop.sub, styles.cveLink)}</div>
                      </div>
                    </div>
                    {i < ap.hops.length - 1 && (
                      <ChevronRight size={14} color="#4b5563" style={{ flexShrink: 0 }} />
                    )}
                  </div>
                ))}
              </div>

              {ap.cves.length > 0 && (
                <div className={styles.cveRow}>
                  {ap.cves.map((c) => {
                    const match = c.match(/CVE-\d{4}-\d+/);
                    const cveId = match ? match[0] : null;
                    return cveId ? (
                      <a key={c} href={nvdUrl(cveId)} target="_blank" rel="noopener noreferrer" className={styles.cveTag} style={{ textDecoration: "none" }}>{c}</a>
                    ) : (
                      <span key={c} className={styles.cveTag}>{c}</span>
                    );
                  })}
                </div>
              )}

              <div className={styles.remBox}>
                <div className={styles.remLabel}>Recommended fix</div>
                <div className={styles.remText}>{ap.remediation}</div>
              </div>
            </div>
          ))}
        </div>

      </div>

      {/* ── CTA ── */}
      <div className={styles.cta}>
        <h2 className={styles.ctaTitle}>Does your district look like Lakewood?</h2>
        <p className={styles.ctaSub}>
          Upload one CSV from Defender, Google Admin, or Tenable.
          Your first attack path appears in under 10 minutes.
        </p>
        <div className={styles.ctaBtns}>
          <Link href="/register" className={styles.ctaPrimary}>Start Free Trial — No Credit Card →</Link>
          <Link href="/grants" className={styles.ctaSecondary}>💰 Apply for Grant Funding</Link>
        </div>
        <div className={styles.ctaMeta}>$4/device/year · SLCGP grant eligible · No new agents required</div>
      </div>

      {/* ── FOOTER ── */}
      <footer className={styles.footer}>
        <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
          <div style={{ opacity: 0.5 }}><LogoMark size={20} /></div>
          <span style={{ color: "#64748b", fontSize: "13px" }}>© 2026 PathDefend · Built for K-12 school districts.</span>
        </div>
        <div style={{ display: "flex", gap: "24px" }}>
          <a href="#" style={{ color: "#4b5563", fontSize: "13px", textDecoration: "none" }}>Privacy</a>
          <a href="#" style={{ color: "#4b5563", fontSize: "13px", textDecoration: "none" }}>Terms</a>
          <Link href="/grants" style={{ color: "#4b5563", fontSize: "13px", textDecoration: "none" }}>Grants</Link>
        </div>
      </footer>

    </div>
  );
}
