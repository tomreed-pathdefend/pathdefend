import Link from "next/link";
import { nvdUrl } from "@/lib/cve";
import LogoMark from "@/components/ui/LogoMark";
import PublicChat from "@/components/PublicChat";
import ThemeToggleButton from "@/components/ui/ThemeToggleButton";
import styles from "./homepage.module.css";

export default function LandingPage() {
  return (
    <div className={styles.page}>

      {/* ── ANNOUNCEMENT BAR ── */}
      <div className={styles.topBar}>
        PowerSchool breach (Dec 2024) exposed 60M+ student records via an unpatched SIS server.
        PathDefend&apos;s K-12 template maps this exact attack path.
        <Link href="/register" className="">Is your district exposed? →</Link>
      </div>

      {/* ── NAV ── */}
      <nav className={styles.navBar}>
        <Link href="/" style={{ textDecoration: "none", display: "flex", alignItems: "center", gap: "10px" }}>
          <LogoMark size={28} />
          <span style={{ fontWeight: 700, fontSize: "18px", lineHeight: 1 }}><span style={{ color: "#93c5fd" }}>Path</span><span style={{ color: "#ffffff" }}>Defend</span></span>
        </Link>
        <div className={styles.navLinks}>
          <a href="#how">How It Works</a>
          <a href="#compare">Investigations</a>
          <a href="#pricing">Pricing</a>
          <Link href="/demo">Explore Demo</Link>
          <Link href="/grants" className={styles.grant}>💰 Grant Funding</Link>
        </div>
        <div className={styles.navActions}>
          <ThemeToggleButton />
          <Link href="/login" className={styles.navSignin}>Sign In</Link>
          <Link href="/register" className={styles.navCta}>Start Free Trial</Link>
        </div>
      </nav>

      {/* ── HERO ── */}
      <section className={styles.hero}>
        <div className={styles.heroInner}>

          {/* Left: Copy */}
          <div>
            <div className={styles.pill}>
              <span className={styles.pillDot}></span>
              Built exclusively for K-12 school districts
            </div>
            <h1 className={styles.heroTitle}>
              Protect Student Data with a <span className={styles.blue}>Daily Security Brief.</span>
            </h1>
            <p className={styles.heroSub}>
              PathDefend reads the tools your district already owns — Defender, Google Admin,
              Active Directory, Meraki — and tells you exactly what to fix this week. No new
              agents, no security team required.
            </p>
            <div className={styles.heroCtas}>
              <Link href="/register" className={styles.btnPrimary}>Start Free Trial →</Link>
              <Link href="/grants" className={styles.btnSecondary}>💰 Apply for Grant Funding</Link>
            </div>
            <div className={styles.heroMeta}>
              No new software to install
              <span>·</span>
              Upload existing tool exports
              <span>·</span>
              Results in 10 minutes
              <span>·</span>
              SLCGP grant eligible
            </div>
          </div>

          {/* Right: Morning Brief Widget */}
          <div className={styles.widget}>
            <div className={styles.widgetBar}>
              <span className={styles.widgetBarTitle}>🛡 LUSD MORNING BRIEF</span>
              <span className={styles.widgetBarTime}>Mon 6:00 AM</span>
            </div>
            <div className={styles.widgetStats}>
              <div className={styles.ws}>
                <div className={`${styles.wsNum} ${styles.wsRed}`}>3</div>
                <div className={styles.wsLbl}>Critical paths</div>
              </div>
              <div className={styles.ws}>
                <div className={`${styles.wsNum} ${styles.wsOrange}`}>7</div>
                <div className={styles.wsLbl}>High priority</div>
              </div>
              <div className={styles.ws}>
                <div className={`${styles.wsNum} ${styles.wsBlue}`}>1,986</div>
                <div className={styles.wsLbl}>Devices monitored</div>
              </div>
              <div className={styles.ws}>
                <div className={`${styles.wsNum} ${styles.wsGreen}`}>5</div>
                <div className={styles.wsLbl}>Fixed this week</div>
              </div>
            </div>
            <div className={styles.widgetBody}>
              <div className={styles.widgetSectionLabel}>Top 5 investigations — fix these first</div>

              <div className={styles.invItem}>
                <div className={`${styles.invRank} ${styles.r1}`}>1</div>
                <div className={styles.invContent}>
                  <div className={styles.invTitle}>Student VLAN can reach SIS server via SMB</div>
                  <div className={styles.invDetail}><a href={nvdUrl("CVE-2023-46604")} target="_blank" rel="noopener noreferrer" className={styles.cveLink}>CVE-2023-46604</a> · CVSS 9.8 · Meraki + Defender + Tenable</div>
                </div>
                <span className={`${styles.sevBadge} ${styles.sevCritical}`}>CRITICAL</span>
              </div>

              <div className={styles.invItem}>
                <div className={`${styles.invRank} ${styles.r2}`}>2</div>
                <div className={styles.invContent}>
                  <div className={styles.invTitle}>Domain Controller exposed via unpatched staff endpoint</div>
                  <div className={styles.invDetail}><a href={nvdUrl("CVE-2023-23397")} target="_blank" rel="noopener noreferrer" className={styles.cveLink}>CVE-2023-23397</a> · CVSS 9.8 · Active Directory + Defender</div>
                </div>
                <span className={`${styles.sevBadge} ${styles.sevCritical}`}>CRITICAL</span>
              </div>

              <div className={styles.invItem}>
                <div className={`${styles.invRank} ${styles.r3}`}>3</div>
                <div className={styles.invContent}>
                  <div className={styles.invTitle}>Vendor remote access path to internal network</div>
                  <div className={styles.invDetail}>Meraki policy gap · 2 recommended actions</div>
                </div>
                <span className={`${styles.sevBadge} ${styles.sevHigh}`}>HIGH</span>
              </div>

              <div className={styles.invItem}>
                <div className={`${styles.invRank} ${styles.r4}`}>4</div>
                <div className={styles.invContent}>
                  <div className={styles.invTitle}>18 Chromebooks offline 45+ days — unmanaged</div>
                  <div className={styles.invDetail}>Google Admin · possible lost or stolen devices</div>
                </div>
                <span className={`${styles.sevBadge} ${styles.sevMed}`}>MEDIUM</span>
              </div>

              <div className={styles.invItem}>
                <div className={`${styles.invRank} ${styles.r5}`}>5</div>
                <div className={styles.invContent}>
                  <div className={styles.invTitle}>3 stale admin accounts — 90+ days inactive</div>
                  <div className={styles.invDetail}>Active Directory · review or disable</div>
                </div>
                <span className={`${styles.sevBadge} ${styles.sevMed}`}>MEDIUM</span>
              </div>
            </div>
            <div className={styles.widgetFooter}>
              <Link href="/register">View full report →</Link>
              <span className={styles.widgetFooterNote}>Superintendent PDF ready</span>
            </div>
          </div>

        </div>
      </section>

      {/* ── TOOLS STRIP ── */}
      <div className={styles.toolsStrip}>
        <div className={styles.toolsStripLabel}>Works with the tools your district already has — 41 supported formats</div>
        <div className={styles.toolsRow}>
          {["Google Admin (Chromebooks)", "Microsoft Defender", "Cisco Meraki", "Active Directory"].map((t) => (
            <span key={t} className={`${styles.toolPill} ${styles.toolPillHighlight}`}>{t}</span>
          ))}
          {["Tenable", "CrowdStrike", "Jamf", "Microsoft Intune", "Okta", "FortiGate", "SentinelOne", "Qualys", "Azure AD", "Palo Alto", "+ 27 more"].map((t) => (
            <span key={t} className={styles.toolPill}>{t}</span>
          ))}
        </div>
      </div>

      {/* ── HOW IT WORKS ── */}
      <section id="how" className={styles.howSection}>
        <div className={styles.howInner}>
          <div className={styles.sectionEyebrow}>How PathDefend Works</div>
          <h2 className={styles.sectionTitle}>From Export to Action in 10 Minutes.</h2>
          <p className={styles.sectionSub}>No implementation project. No professional services. No security engineer on staff required.</p>
          <div className={styles.howGrid}>
            <div className={styles.howCard}>
              <div className={styles.howStep}>1</div>
              <h3 className={styles.howCardTitle}>Export from your existing tools</h3>
              <p className={styles.howCardDesc}>Export CSVs from Defender, Google Admin, Active Directory, Meraki — whatever you already run. Drag and drop into PathDefend.</p>
              <div className={styles.howTools}>
                {["Defender", "Google Admin", "AD", "Meraki", "Tenable", "+36"].map((t) => (
                  <span key={t} className={styles.howTool}>{t}</span>
                ))}
              </div>
              <div className={styles.howTime}>⏱ 5 minutes</div>
            </div>
            <div className={styles.howCard}>
              <div className={styles.howStep}>2</div>
              <h3 className={styles.howCardTitle}>Correlate your security data</h3>
              <p className={styles.howCardDesc}>We stitch every tool&apos;s data into connected investigations — Chromebooks, Windows endpoints, network topology, user accounts — so you can see what no single tool can show you alone.</p>
              <div className={styles.howTime}>⏱ 3–5 minutes processing</div>
            </div>
            <div className={styles.howCard}>
              <div className={styles.howStep}>3</div>
              <h3 className={styles.howCardTitle}>Your top 5 investigations every Monday</h3>
              <p className={styles.howCardDesc}>Not 50,000 alerts. Five prioritized, actionable investigations with plain-English steps your IT team can execute — plus a PDF your superintendent can present to the school board.</p>
              <div className={styles.howTime}>⏱ Every Monday morning</div>
            </div>
          </div>
        </div>
      </section>

      {/* ── WORKFLOW COMPARISON ── */}
      <section id="compare" className={styles.compareSection}>
        <div className={styles.compareInner}>
          <div className={styles.sectionEyebrow} style={{ textAlign: "center" }}>Why PathDefend</div>
          <h2 className={styles.sectionTitle}>Your Security Stack Was Never Designed To Work Together.</h2>
          <p className={styles.sectionSub}>Every tool answers a different question. Stitching the answers together is a full-time job — and most districts don&apos;t have that person.</p>

          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "24px", marginTop: "48px" }}>

            {/* Traditional */}
            <div style={{ background: "#f8fafc", border: "1px solid #dbe5f2", borderRadius: "20px", padding: "32px" }}>
              <div style={{ fontSize: "12px", fontWeight: 800, textTransform: "uppercase", letterSpacing: ".1em", color: "#94a3b8", marginBottom: "20px" }}>Traditional Workflow</div>
              <div style={{ display: "flex", flexDirection: "column", gap: 0 }}>
                {[
                  { icon: "🔲", title: "Open Defender",         sub: "Check endpoint alerts" },
                  { icon: "🌐", title: "Open Meraki Dashboard", sub: "Check network traffic" },
                  { icon: "👤", title: "Open Active Directory", sub: "Check user accounts" },
                  { icon: "📊", title: "Build a spreadsheet",   sub: "Manually correlate across tools" },
                  { icon: "📅", title: "Schedule a meeting",    sub: "To discuss what it all means" },
                ].map((row, i) => (
                  <div key={i}>
                    <div style={{ display: "flex", alignItems: "center", gap: "14px", padding: "14px", background: "white", border: "1px solid #dbe5f2", borderRadius: "12px" }}>
                      <span style={{ fontSize: "18px" }}>{row.icon}</span>
                      <div>
                        <div style={{ fontSize: "14px", fontWeight: 700 }}>{row.title}</div>
                        <div style={{ fontSize: "12px", color: "#64748b" }}>{row.sub}</div>
                      </div>
                    </div>
                    <div style={{ display: "flex", justifyContent: "center", padding: "4px 0", color: "#cbd5e1", fontSize: "18px" }}>↓</div>
                  </div>
                ))}
                <div style={{ display: "flex", alignItems: "center", gap: "14px", padding: "14px", background: "#fff7ed", border: "1px solid #fed7aa", borderRadius: "12px" }}>
                  <span style={{ fontSize: "18px" }}>🤷</span>
                  <div>
                    <div style={{ fontSize: "14px", fontWeight: 700, color: "#ea580c" }}>Guess what to fix first</div>
                    <div style={{ fontSize: "12px", color: "#64748b" }}>Hope it was the right call</div>
                  </div>
                </div>
              </div>
              <div style={{ marginTop: "20px", fontSize: "13px", color: "#94a3b8", textAlign: "center" }}>Hours of manual work · Every week</div>
            </div>

            {/* PathDefend */}
            <div style={{ background: "#eff6ff", border: "2px solid #2463fe", borderRadius: "20px", padding: "32px" }}>
              <div style={{ fontSize: "12px", fontWeight: 800, textTransform: "uppercase", letterSpacing: ".1em", color: "#2463fe", marginBottom: "20px" }}>With PathDefend</div>
              <div style={{ display: "flex", flexDirection: "column", gap: 0 }}>
                <div style={{ display: "flex", alignItems: "center", gap: "14px", padding: "14px", background: "white", border: "1px solid #bfdbfe", borderRadius: "12px" }}>
                  <span style={{ fontSize: "18px" }}>📤</span>
                  <div>
                    <div style={{ fontSize: "14px", fontWeight: 700 }}>Upload your exports</div>
                    <div style={{ fontSize: "12px", color: "#64748b" }}>Defender, Google Admin, AD, Meraki</div>
                  </div>
                </div>
                <div style={{ display: "flex", justifyContent: "center", padding: "4px 0", color: "#93c5fd", fontSize: "18px" }}>↓</div>
                <div style={{ display: "flex", alignItems: "center", gap: "14px", padding: "14px", background: "white", border: "1px solid #bfdbfe", borderRadius: "12px" }}>
                  <span style={{ fontSize: "18px" }}>⚡</span>
                  <div>
                    <div style={{ fontSize: "14px", fontWeight: 700 }}>PathDefend correlates everything</div>
                    <div style={{ fontSize: "12px", color: "#64748b" }}>Automatically, across all 41 tools</div>
                  </div>
                </div>
                <div style={{ display: "flex", justifyContent: "center", padding: "4px 0", color: "#93c5fd", fontSize: "18px" }}>↓</div>
                <div style={{ display: "flex", alignItems: "center", gap: "14px", padding: "20px", background: "#0f2340", borderRadius: "12px", marginTop: "4px" }}>
                  <span style={{ fontSize: "22px" }}>🛡</span>
                  <div>
                    <div style={{ fontSize: "15px", fontWeight: 800, color: "white" }}>Your morning brief is ready</div>
                    <div style={{ fontSize: "13px", color: "#7da9d4", marginTop: "2px" }}>Top 5 investigations · What to fix first · Board PDF ready</div>
                  </div>
                </div>
                <div style={{ flex: 1, minHeight: "120px", display: "flex", alignItems: "center", justifyContent: "center", marginTop: "16px" }}>
                  <div style={{ textAlign: "center" }}>
                    <div style={{ fontSize: "40px", fontWeight: 900, color: "#2463fe", letterSpacing: "-.03em" }}>10 min</div>
                    <div style={{ fontSize: "14px", color: "#64748b", marginTop: "6px" }}>From export to answers</div>
                  </div>
                </div>
              </div>
              <div style={{ marginTop: "20px", fontSize: "13px", color: "#2463fe", fontWeight: 700, textAlign: "center" }}>Every Monday morning · Automatically</div>
            </div>

          </div>
        </div>
      </section>

      {/* ── K-12 ATTACK PATHS ── */}
      <section className={styles.pathSection}>
        <div className={styles.pathInner}>
          <div className={styles.pathText}>
            <div className={styles.sectionEyebrow}>K-12 Attack Path Templates</div>
            <h2 className={styles.sectionTitle}>The 4 Paths Every District Needs to Know.</h2>
            <p className={styles.sectionSub}>Every K-12 district has the same four attack paths. PathDefend detects all four automatically — including the exact path from the December 2024 PowerSchool breach.</p>
            <Link href="/register" className={styles.btnSecondary} style={{ marginTop: "8px" }}>View sample investigation report →</Link>
          </div>
          <div className={styles.pathCards}>
            <div className={styles.pathCard}>
              <div className={`${styles.pathNum} ${styles.pnRed}`}>AP1</div>
              <div>
                <h4 className={styles.pathCardTitle}>Phishing → Active Directory Takeover</h4>
                <p className={styles.pathCardDesc}>Staff clicks phishing link → credential harvested → lateral movement to Domain Controller → full district access.</p>
                <span className={`${styles.pathBadge} ${styles.pbRed}`}>Most common K-12 path</span>
              </div>
            </div>
            <div className={styles.pathCard}>
              <div className={`${styles.pathNum} ${styles.pnRed}`}>AP2</div>
              <div>
                <h4 className={styles.pathCardTitle}>Vendor VPN → PowerSchool SIS</h4>
                <p className={styles.pathCardDesc}>Third-party vendor access + unpatched SIS server = 60M student records exposed. The December 2024 PowerSchool pattern.</p>
                <span className={`${styles.pathBadge} ${styles.pbRed}`}>PowerSchool breach pattern</span>
              </div>
            </div>
            <div className={styles.pathCard}>
              <div className={`${styles.pathNum} ${styles.pnOrange}`}>AP3</div>
              <div>
                <h4 className={styles.pathCardTitle}>Unpatched Server → Ransomware Deployment</h4>
                <p className={styles.pathCardDesc}>Critical CVE on internet-facing server enables remote code execution → ransomware deployed district-wide.</p>
                <span className={`${styles.pathBadge} ${styles.pbOrange}`}>High severity</span>
              </div>
            </div>
            <div className={styles.pathCard}>
              <div className={`${styles.pathNum} ${styles.pnOrange}`}>AP4</div>
              <div>
                <h4 className={styles.pathCardTitle}>Student Chromebook → Server VLAN Pivot</h4>
                <p className={styles.pathCardDesc}>Flat network allows student VLAN to reach server VLAN on port 445. Student device used as ransomware pivot point.</p>
                <span className={`${styles.pathBadge} ${styles.pbOrange}`}>Flat network risk</span>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* ── PRICING ── */}
      <section id="pricing" className={styles.pricingSection}>
        <div className={styles.pricingInner}>
          <div className={styles.sectionEyebrow}>Pricing</div>
          <h2 className={styles.sectionTitle}>Transparent Pricing for District Budgets.</h2>
          <p className={styles.sectionSub} style={{ margin: "0 auto 12px" }}>$4 per device per year. No surprises. Grant-invoice format available.</p>
          <div className={styles.grantBadge}>
            🏛️ SLCGP and state cybersecurity grants can cover 100% of your PathDefend subscription.
            <Link href="/grants">Download grant language →</Link>
          </div>

          {/* Single price card */}
          <div style={{ background: "white", border: "2px solid #2463fe", borderRadius: "24px", padding: "48px", maxWidth: "560px", margin: "0 auto 32px", textAlign: "center", boxShadow: "0 8px 32px rgba(36,99,254,.10)" }}>
            <div style={{ fontSize: "64px", fontWeight: 900, letterSpacing: "-.04em", color: "#172033" }}>$4</div>
            <div style={{ fontSize: "20px", color: "#64748b", marginTop: "4px", marginBottom: "32px" }}>per device, per year</div>
            <div style={{ display: "flex", flexDirection: "column", gap: "12px", textAlign: "left", marginBottom: "32px" }}>
              {[
                "All 41 parsers — every tool your district already runs",
                "K-12 attack path templates — including PowerSchool pattern",
                "Weekly morning briefing — your top 5 investigations",
                "Board-ready PDF reports — superintendent language built in",
                "Grant invoice format — SLCGP reimbursement ready",
              ].map((f) => (
                <div key={f} style={{ display: "flex", gap: "12px", alignItems: "center", fontSize: "15px", color: "#374151" }}>
                  <span style={{ color: "#16a34a", fontWeight: 800 }}>✓</span> {f}
                </div>
              ))}
            </div>
            <Link href="/register" className={styles.btnPrimary} style={{ display: "block", textAlign: "center", fontSize: "16px" }}>Start Free Trial →</Link>
          </div>

          {/* Size examples */}
          <div style={{ display: "grid", gridTemplateColumns: "repeat(3,1fr)", gap: "16px", maxWidth: "700px", margin: "0 auto" }}>
            <div style={{ background: "white", border: "1px solid #dbe5f2", borderRadius: "14px", padding: "20px", textAlign: "center" }}>
              <div style={{ fontSize: "11px", fontWeight: 800, textTransform: "uppercase", letterSpacing: ".1em", color: "#94a3b8", marginBottom: "8px" }}>Small District</div>
              <div style={{ fontSize: "24px", fontWeight: 900, color: "#172033" }}>$2,000</div>
              <div style={{ fontSize: "13px", color: "#64748b", marginTop: "4px" }}>500 devices / year</div>
            </div>
            <div style={{ background: "#eaf3ff", border: "1px solid #bfdbfe", borderRadius: "14px", padding: "20px", textAlign: "center" }}>
              <div style={{ fontSize: "11px", fontWeight: 800, textTransform: "uppercase", letterSpacing: ".1em", color: "#2463fe", marginBottom: "8px" }}>Medium District</div>
              <div style={{ fontSize: "24px", fontWeight: 900, color: "#172033" }}>$6,000</div>
              <div style={{ fontSize: "13px", color: "#64748b", marginTop: "4px" }}>1,500 devices / year</div>
            </div>
            <div style={{ background: "white", border: "1px solid #dbe5f2", borderRadius: "14px", padding: "20px", textAlign: "center" }}>
              <div style={{ fontSize: "11px", fontWeight: 800, textTransform: "uppercase", letterSpacing: ".1em", color: "#94a3b8", marginBottom: "8px" }}>Large District</div>
              <div style={{ fontSize: "24px", fontWeight: 900, color: "#172033" }}>$12,000</div>
              <div style={{ fontSize: "13px", color: "#64748b", marginTop: "4px" }}>3,000 devices / year</div>
            </div>
          </div>
        </div>
      </section>

      {/* ── CTA ── */}
      <section className={styles.ctaSection}>
        <div className={styles.sectionEyebrow}>Get Started</div>
        <h2 className={styles.sectionTitle}>See Your District&apos;s Attack Paths Today.</h2>
        <p className={styles.sectionSub}>Upload one CSV. Your first investigation in 10 minutes. No contract, no agents, no security degree required.</p>
        <div className={styles.ctaCards}>
          <div className={`${styles.ctaCard} ${styles.ctaCardBlue}`}>
            <h3 className={styles.ctaCardTitle}>Start Free Trial</h3>
            <p className={styles.ctaCardDesc}>Upload one export file and see your first attack path in under 10 minutes. No credit card required.</p>
            <Link href="/register" className={`${styles.ctaBtn} ${styles.btnWhite}`}>Get Started →</Link>
          </div>
          <div className={`${styles.ctaCard} ${styles.ctaCardLight}`}>
            <h3 className={styles.ctaCardTitle}>Apply for Grant Funding</h3>
            <p className={styles.ctaCardDesc}>SLCGP and state cybersecurity grants can cover your entire subscription. We provide the application language.</p>
            <Link href="/grants" className={`${styles.ctaBtn} ${styles.btnDark}`}>View Grant Guide →</Link>
          </div>
        </div>
      </section>

      <PublicChat page="homepage" />

      {/* ── FOOTER ── */}
      <footer className={styles.footer}>
        <div className={styles.footerBrand}>
          <div style={{ opacity: 0.6 }}>
            <LogoMark size={22} />
          </div>
          <span className={styles.footerName}>© 2026 PathDefend · Built for K-12 school districts.</span>
        </div>
        <div className={styles.footerLinks}>
          <a href="#">Privacy</a>
          <a href="#">Terms</a>
          <a href="#">Contact</a>
        </div>
      </footer>

    </div>
  );
}
