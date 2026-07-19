import Link from "next/link";
import { ChevronRight, CheckCircle, FileText, DollarSign, Shield, Copy } from "lucide-react";
import LogoMark from "@/components/ui/LogoMark";
import styles from "./grants.module.css";

const NIST_ALIGNMENT = [
  { fn: "Identify", control: "Asset Management (ID.AM)", how: "Discovers all assets across 41 security tool exports and maps them into a unified attack graph." },
  { fn: "Identify", control: "Risk Assessment (ID.RA)", how: "Scores every attack path 0–10 and surfaces critical exposure before attackers exploit it." },
  { fn: "Protect", control: "Protective Technology (PR.PT)", how: "Identifies gaps in existing tool coverage — shows exactly where protections are missing across the attack chain." },
  { fn: "Detect", control: "Security Continuous Monitoring (DE.CM)", how: "Correlates telemetry from existing tools (Defender, CrowdStrike, Tenable) into a single detection surface." },
  { fn: "Respond", control: "Analysis (RS.AN)", how: "Executive report maps attack paths to plain-English findings and prioritized recommended actions." },
];

const GRANTS = [
  {
    name: "SLCGP",
    full: "State and Local Cybersecurity Grant Program",
    admin: "CISA + FEMA via State Homeland Security Offices",
    amount: "~$200M/yr distributed to states",
    eligible: "School districts apply to their state for subgrants",
    nist: "Required — state plans must align to NIST CSF",
    notes: "PathDefend directly satisfies SLCGP eligible activities: asset identification, risk assessment, and continuous monitoring.",
    highlight: true,
  },
  {
    name: "E-Rate",
    full: "Schools and Libraries Program (E-Rate)",
    admin: "FCC / USAC",
    amount: "Up to 90% discount for high-need districts",
    eligible: "Category 2 — network infrastructure (switches, wireless, firewalls)",
    nist: "Not required",
    notes: "E-Rate covers network infrastructure, not security software. PathDefend is not E-Rate eligible. Use E-Rate for Meraki/Cisco networking hardware, then SLCGP to fund PathDefend on top of it.",
    highlight: false,
  },
  {
    name: "ESSER III",
    full: "Elementary and Secondary School Emergency Relief Fund",
    admin: "US Dept. of Education via states",
    amount: "Remaining funds vary by state",
    eligible: "Technology and cybersecurity infrastructure",
    nist: "Not required",
    notes: "Check with your state education agency for remaining availability.",
    highlight: false,
  },
  {
    name: "COPS / BJA",
    full: "Bureau of Justice Assistance Grants",
    admin: "US Dept. of Justice",
    amount: "Varies per grant cycle",
    eligible: "Public safety technology including cybersecurity",
    nist: "Recommended",
    notes: "Less commonly used for K-12 but applicable for districts with public safety systems.",
    highlight: false,
  },
];

const GRANT_LANGUAGE = `[District Name] will procure PathDefend attack path intelligence software to fulfill SLCGP eligible activities under the NIST Cybersecurity Framework:

• ID.AM (Asset Management): PathDefend integrates with existing security tools including Microsoft Defender, Active Directory, and Google Workspace to inventory all assets and map relationships across the district's environment.

• ID.RA (Risk Assessment): PathDefend's graph engine identifies and scores attack paths from entry points (student devices, staff endpoints, vendor VPNs) to critical assets (Student Information Systems, financial systems, administrative networks), mapped to FERPA, NIST CSF, and CISA K-12 Cybersecurity Guidance.

• DE.CM (Security Continuous Monitoring): PathDefend correlates telemetry from [District's existing tools] into a unified attack graph, surfacing cross-tool attack paths that individual vendor dashboards cannot detect.

This procurement requires no new security agents or infrastructure changes. PathDefend ingests exports from tools the district already owns, providing immediate value without additional deployment cost. Findings are delivered in an executive report suitable for school board presentation, fulfilling the district's obligation to demonstrate cybersecurity posture to stakeholders.

Vendor: PathDefend Inc. | Contact: grants@pathdefend.com | Website: https://app.pathdefend.com

Budget Line:
$4.00 per enrolled device per year × [number of devices] = $[total] / year
Optional: 3-year prepay at 15% discount = $[total × 3 × 0.85] (invoiced in Year 1)`;

export default function GrantsPage() {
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
          <Link href="/register" className={styles.navCta}>Start Free Trial</Link>
        </div>
      </nav>

      {/* ── HERO ── */}
      <section className={styles.hero}>
        <div style={{ display: "inline-flex", alignItems: "center", gap: "8px", background: "rgba(22,163,74,.1)", border: "1px solid rgba(22,163,74,.25)", borderRadius: "999px", padding: "8px 16px", color: "#16a34a", fontWeight: 700, fontSize: "13px", marginBottom: "24px" }}>
          <DollarSign size={14} />
          SLCGP · ESSER — Grant Eligible
        </div>
        <h1 className={styles.heroTitle}>
          PathDefend is Eligible for<br />
          <span className={styles.heroGreen}>Federal Grant Funding</span>
        </h1>
        <p className={styles.heroSub}>
          School districts can fund PathDefend through SLCGP and ESSER grants.
          We&apos;ll help you write the application. No budget? No problem.
        </p>
        <div className={styles.heroCtas}>
          <a href="mailto:grants@pathdefend.com" className={styles.btnGreen}>
            Get Grant Help <ChevronRight size={16} />
          </a>
          <a href="#language" className={styles.btnOutline}>
            Copy Grant Language
          </a>
        </div>
      </section>

      {/* ── WHY ELIGIBLE ── */}
      <section className={styles.sectionAlt}>
        <div className={styles.sectionInner}>
          <div className={styles.sectionEyebrow}>NIST CSF Alignment</div>
          <h2 className={styles.sectionTitle}>Why PathDefend Qualifies</h2>
          <p className={styles.sectionSub}>
            SLCGP requires grantees to align spending to the NIST Cybersecurity Framework. PathDefend satisfies five core NIST CSF functions.
          </p>
          <div className={styles.nistList}>
            {NIST_ALIGNMENT.map((item) => (
              <div key={item.control} className={styles.nistItem}>
                <CheckCircle size={18} color="#16a34a" style={{ flexShrink: 0, marginTop: "2px" }} />
                <div>
                  <div className={styles.nistMeta}>
                    <span className={styles.nistFn}>{item.fn}</span>
                    <span className={styles.nistControl}>{item.control}</span>
                  </div>
                  <p className={styles.nistHow}>{item.how}</p>
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* ── GRANT PROGRAMS ── */}
      <section className={styles.section}>
        <div className={styles.sectionInner}>
          <div className={styles.sectionEyebrow}>Funding Sources</div>
          <h2 className={styles.sectionTitle}>Applicable Grant Programs</h2>
          <p className={styles.sectionSub}>Check with your state homeland security office for current SLCGP availability and subgrant deadlines.</p>
          <div className={styles.grantList}>
            {GRANTS.map((g) => (
              <div key={g.name} className={g.highlight ? styles.grantCardHighlight : styles.grantCard}>
                <div className={styles.grantTop}>
                  <div>
                    <div className={styles.grantNameRow}>
                      <span className={g.highlight ? styles.grantBadgeHighlight : styles.grantBadge}>{g.name}</span>
                      <span className={styles.grantFull}>{g.full}</span>
                    </div>
                    <p className={styles.grantAdmin}>{g.admin}</p>
                  </div>
                  <div className={styles.grantAmount}>{g.amount}</div>
                </div>
                <div className={styles.grantGrid}>
                  <div>
                    <div className={styles.grantMetaLabel}>Eligibility</div>
                    <div className={styles.grantMetaValue}>{g.eligible}</div>
                  </div>
                  <div>
                    <div className={styles.grantMetaLabel}>NIST Required</div>
                    <div className={styles.grantMetaValue}>{g.nist}</div>
                  </div>
                </div>
                <p className={styles.grantNotes}>{g.notes}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* ── PRICING ── */}
      <section className={styles.sectionAlt}>
        <div className={styles.sectionInner}>
          <div className={styles.sectionEyebrow}>Pricing</div>
          <h2 className={styles.sectionTitle}>Pricing for Your Grant Budget</h2>
          <p className={styles.sectionSub}>Per-device annual pricing — easy to itemize in a subgrant application.</p>
          <div className={styles.pricingGrid}>
            {[
              { size: "Small District", devices: "500 devices", annual: "$2,000 / year", prepay: "$5,100 / 3 years", highlight: false },
              { size: "Mid-Size District", devices: "2,000 devices", annual: "$8,000 / year", prepay: "$20,400 / 3 years", highlight: true },
              { size: "Large District", devices: "8,000 devices", annual: "$32,000 / year", prepay: "$81,600 / 3 years", highlight: false },
            ].map((tier) => (
              <div key={tier.size} className={tier.highlight ? styles.priceTierHighlight : styles.priceTier}>
                <div className={tier.highlight ? styles.priceTierLabelHighlight : styles.priceTierLabel}>{tier.size}</div>
                <div className={styles.priceTierAnnual}>{tier.annual}</div>
                <div className={styles.priceTierDevices}>{tier.devices}</div>
                <div className={styles.priceTierPrepay}>{tier.prepay} (15% off)</div>
              </div>
            ))}
          </div>
          <div className={styles.priceBreakdown}>
            <div className={styles.priceRow}>
              <span className={styles.priceRowLabel}>Base platform</span>
              <span className={styles.priceRowValue}>$4 / device / year</span>
            </div>
            <div className={styles.priceRow}>
              <span className={styles.priceRowLabel}>3-year prepay discount</span>
              <span className={styles.priceRowValue}>15% off — full invoice in year one</span>
            </div>
            <div className={styles.priceRow}>
              <span className={styles.priceRowLabel}>SLCGP budget line</span>
              <span className={styles.priceRowValue}>Identify + Detect (ID.AM, ID.RA, DE.CM)</span>
            </div>
          </div>
        </div>
      </section>

      {/* ── GRANT LANGUAGE ── */}
      <section id="language" className={styles.languageSection}>
        <div className={styles.sectionInner}>
          <div className={styles.languageHeader}>
            <FileText size={20} color="#2463fe" />
            <h2 className={styles.languageTitle}>Ready-to-Use Grant Justification</h2>
          </div>
          <p className={styles.languageSub}>
            Copy and paste this into your SLCGP subgrant application. Replace bracketed fields with your district&apos;s details.
          </p>
          <div className={styles.languageBox}>
            <pre className={styles.languagePre}>{GRANT_LANGUAGE}</pre>
            <div className={styles.copyHint}>
              <Copy size={12} />
              Copy text above
            </div>
          </div>
        </div>
      </section>

      {/* ── CTA ── */}
      <section className={styles.ctaSection}>
        <Shield size={32} color="#2463fe" style={{ margin: "0 auto 16px" }} />
        <h2 className={styles.ctaTitle}>We&apos;ll Help You Write the Application</h2>
        <p className={styles.ctaSub}>
          Email us and we&apos;ll review your draft, confirm eligibility with your state office, and connect you with your state&apos;s SLCGP coordinator.
        </p>
        <div className={styles.ctaBtns}>
          <a href="mailto:grants@pathdefend.com" className={styles.btnBlue}>
            Email grants@pathdefend.com <ChevronRight size={16} />
          </a>
          <Link href="/register" className={styles.btnOutline}>
            Start Free Trial First
          </Link>
        </div>
      </section>

      {/* ── FOOTER ── */}
      <footer className={styles.footer}>
        <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
          <div style={{ opacity: 0.6 }}><LogoMark size={22} /></div>
          <span style={{ color: "#94a3b8", fontSize: "13px" }}>© 2026 PathDefend · Built for K-12 school districts.</span>
        </div>
        <div className={styles.footerLinks}>
          <a href="#">Privacy</a>
          <a href="#">Terms</a>
          <Link href="/">Home</Link>
        </div>
      </footer>

    </div>
  );
}
