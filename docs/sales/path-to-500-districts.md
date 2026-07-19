# PathDefend — Realistic Path to 500 K-12 Districts

*Last updated: 2026-07-07*

---

## Company Story — For MSP Partner Conversations Only

*This narrative is for verbal use in MSP calls and partner meetings. Do not publish on the website or any public-facing material.*

---

### The 60-Second Version

> "PathDefend is three people and 100 AI agents running 24/7. We built the only attack path platform purpose-built for K-12 school districts — and we built it the same way we think about security: automated, continuous, never off. We're not a 50-person startup burning VC money. We're a lean AI-native team that ships faster than companies ten times our size, which means our economics work and our 20% partner commission is sustainable forever."

---

### The 5-Minute Version

**Who we are:**
We're a three-person company. Everything — the platform, the parsers, the attack path engine, the AI chatbot, the infrastructure, the weekly validation — is operated by 100 AI agents running 24/7. We didn't hire a large engineering team because we didn't need to. AI handles what used to require 20 engineers.

**Why that matters to you as an MSP:**
Your team works business hours. PathDefend works the other 128 hours of the week. When a new CVE drops at midnight on a Friday, it shows up in your partner dashboard by Saturday morning. When a district's network changes, the attack paths update automatically. You get to promise your school clients continuous security intelligence — not quarterly assessments that go stale the day after they're written.

**How we validated the product before taking a single dollar:**
Before we signed our first paying customer, we built a synthetic K-12 school district — Lakewood Unified School District — operated entirely by AI agents. Every week, those agents generate realistic scan files, upload them to PathDefend, and run a full audit: did all the attack paths fire correctly? Did the PowerSchool-style breach path appear? Did the graph update accurately? We required 13 consecutive weekly passes before we accepted a real customer. That's a more rigorous QA process than most 50-person startups run.

**Why we'll never get acquired and pivot away from K-12:**
We're not backed by a VC who needs a 10x exit in 5 years. We built PathDefend to be the permanent home for K-12 attack path intelligence. When you champion us to your school clients, we'll still be here in year 5 — not acqui-hired by CrowdStrike, not pivoting to enterprise, not discontinuing the K-12 product because it wasn't big enough for our investors.

**Why the 20% commission is sustainable:**
A VC-backed competitor with 80 engineers cannot offer 20% partner commission — their burn rate won't allow it. Our cost structure does. Three people and AI agents have margins that human engineering teams can't match. The 20% you earn today is the 20% you'll earn in year 3, year 5, and beyond.

---

*Internal note: Lead with the product demo, not the company story. MSPs want to see the attack path appear from a Tenable upload before they care who built it. Use this narrative after the demo, when they ask "so who are you guys?"*

---

## Market Sizing

| Metric | Number |
|--------|--------|
| US K-12 school districts | ~13,000 |
| Districts with >2,000 students (addressable now) | ~5,000 |
| Managed devices in US K-12 | 55–65 million |
| PathDefend price | $4.00 per device per year |
| TAM (55M devices) | **$220M ARR** |
| SAM (5,000 addressable districts) | ~$110M ARR |

500 districts ≈ 10% of the addressable market — a very achievable position before any serious competitor enters the K-12 niche.

---

## Why K-12 Now

1. **The PowerSchool breach (December 2024)** exposed every major SIS vendor. Every superintendent in the country got a phone call from their board. Urgency is real and documented.
2. **SLCGP grant money is flowing.** Congress funded $1B+ for K-12 cybersecurity. Districts cannot spend it fast enough before October reapplication windows. PathDefend is grant-eligible by design.
3. **No incumbent owns this space.** CrowdStrike, Microsoft, and Palo Alto all have attack path features — inside their own tool silo. A real K-12 attack crosses Google MDM → Microsoft Defender → FortiGate → AD → PowerSchool. No single vendor sees the full chain. PathDefend is the only product that stitches cross-vendor telemetry for K-12.
4. **Most small districts have no IT director.** Under 2,000 students, IT is fully outsourced to an MSP. You cannot reach these districts direct — the MSP is the only door.

---

## District Revenue Examples

| District Size | Devices | Annual Revenue |
|--------------|---------|----------------|
| Small (rural, 500 devices) | 500 | $2,000/yr |
| Mid-size (suburban, 1,500 devices) | 1,500 | $6,000/yr |
| Large (metro, 3,000+ devices) | 3,000 | $12,000/yr |
| Mega (LAUSD: 700,000+ devices) | 700,000 | $2.8M/yr |
| NYC DOE (1.1M devices) | 1,100,000 | $4.4M/yr |

**500-district blended estimate:** Average district in the addressable market runs ~1,500 managed devices. 500 × $6,000 = **$3M ARR baseline.** Mix of larger districts pushes this toward **$5–8M ARR.**

---

## Growth Lever #1 — MSP Channel (Primary Engine)

### The Three-Sided Model

The MSP channel works because PathDefend is structured as a **three-sided relationship** — not a reseller arrangement.

```
        School District
              │
              │ pays $4/device/year directly to PathDefend
              ▼
          PathDefend
              ▲
              │ 20% recurring commission
              │
            MSP
          (operates PathDefend on behalf of the school)
```

This is the Microsoft / Salesforce partner model. The school owns the subscription. The MSP operates it. PathDefend invoices the school and pays the MSP a commission. Nobody competes with anyone.

**What MSPs were afraid of (the wrong model):**
An MSP resells PathDefend → MSP owns the customer → PathDefend is dependent on the MSP → MSP sees PathDefend as replacing their security assessment billable hours.

**What actually happens (the right model):**
The school signs a PathDefend subscription directly. During signup:

```
Managed By:
  ○ School IT
  ● ABC Technology Services (MSP)
```

The MSP gains access to manage the tenant. If the school ever changes MSPs, they update this field — the PathDefend subscription stays, the data stays, no relicensing, no migration. PathDefend's ARR is never at risk from MSP churn.

---

### Why Each Party Benefits

**The school pays PathDefend because they're buying outcomes, not software:**
- Weekly attack path investigations
- Board-ready reports their superintendent can present
- Reduced cyber insurance premiums
- SLCGP grant compliance evidence

This is the same reason they pay for Microsoft licenses, CrowdStrike, and Tenable — they don't operate those products themselves either. PathDefend is the same category of purchase.

**The MSP earns commission without paying the license:**
- 20% of district ARR, recurring, automatic
- A district paying $12,000/year → MSP earns $2,400/year in perpetuity
- PathDefend automates attack path analysis that the MSP previously did manually → lower labor cost on that client
- Board-ready reports make the MSP look proactive without extra work
- Higher client retention (districts that have attack path visibility are harder to churn)

**PathDefend keeps the ARR and the customer relationship:**
- School invoiced directly — ARR belongs to PathDefend
- MSP is a sales and success channel, not a reseller
- Customer relationship survives MSP changes

---

### Two Acquisition Paths, Same Destination

There is no single motion — both paths end at the same place:

```
Path A (district-led):
  District discovers PathDefend
       ↓
  Purchases directly
       ↓
  Invites their MSP to operate it
       ↓
  MSP receives commission

Path B (MSP-led):
  MSP recommends PathDefend
       ↓
  District purchases
       ↓
  MSP operates it and receives commission
```

Both paths result in: PathDefend owns the ARR, school owns the subscription, MSP operates the tool and earns recurring commission. The commission gives MSPs genuine incentive to recommend PathDefend without any risk that PathDefend will displace them.

---

### MSP Partner Economics

**Unit economics at scale (20% commission):**

| MSP Partners | Avg Districts/MSP | Total Districts | PathDefend ARR | MSP Commission |
|-------------|-------------------|----------------|----------------|---------------|
| 5 | 10 | 50 | $300K | $60K |
| 15 | 12 | 180 | $1.1M | $216K |
| 35 | 14 | 490 | $2.9M | $588K |
| 50 | 14 | 700 | $4.2M | $840K |

35 MSP partners → 490 districts → **$2.9M ARR.** This is the path to 500.

**Per-MSP example (10 districts, avg 1,500 devices):**
- District ARR: 10 × $6,000 = $60,000/year flowing through this MSP's clients
- MSP commission: $12,000/year recurring, zero license cost, zero support burden
- MSP labor savings: attack path analysis that previously took 4–8 hours per district per quarter is now automated
- Net benefit to MSP: $12K commission + ~40 hours/year of freed labor per 10 districts

---

### MSP Partner Terms

PathDefend does **not** allow MSPs to resell the license. The school always signs directly. Partner terms:

- **Commission:** 20% of district ARR, paid monthly, for the life of the subscription
- **Access:** MSP gets partner portal access to all tenants where they are listed as operator
- **Portability:** School can change their "Managed By" MSP at any time — commission transfers to the new MSP
- **Support:** PathDefend supports the school directly; MSP handles onboarding and uploads
- **Co-marketing:** MSP can use PathDefend in their own marketing ("our clients run PathDefend")
- **No exclusivity:** MSPs can recommend PathDefend alongside any other tools

---

### Why MSPs Don't Compete With PathDefend

The key insight: PathDefend is not a security assessment company. It is a **continuous monitoring and reporting platform.** MSPs who do security assessments still do security assessments — PathDefend gives them better data to assess with, and a board report to present the findings.

The MSP's billable hours don't go away. They change:
- **Before PathDefend:** 8 hours to manually pull exports, correlate tools, write a findings report
- **After PathDefend:** 1 hour to review the PathDefend report and present it to the superintendent

The MSP just became 8x more efficient on that engagement. Their value to the client went up. PathDefend is a labor multiplier for the MSP, not a replacement.

---

### Target MSP Profile

**Ideal partner characteristics:**
1. Specializes in K-12 (not general SMB MSP — K-12 IT is a different buyer)
2. Manages 8+ school districts
3. Based in a state with active SLCGP grant participation (CA, TX, FL, OH, NY, PA)
4. Already sells or recommends at least one security tool (Defender, CrowdStrike, Meraki)
5. Has a technical account manager who touches clients monthly (not just break-fix)

**Anti-profile (skip these):**
- General MSPs that happen to have one school district client
- MSPs focused on hardware/break-fix rather than managed security
- MSPs in states with no SLCGP activity (low urgency)

---

### Target MSP List — First 20 Partners

Focus Year 1 outreach on these categories. Build the actual named list by scraping CoSN exhibitor lists, CETPA member directories, and LinkedIn searches for "K-12 MSP" or "education technology managed services."

| Priority | MSP Category | States | Est. Districts/MSP |
|----------|-------------|--------|-------------------|
| P0 | K-12-only MSPs (100% education focus) | CA, TX, FL | 15–30 |
| P1 | Regional MSPs with K-12 division | OH, NY, PA, GA | 8–15 |
| P2 | State ed-tech co-ops that also do managed services | Any | 10–25 |
| P3 | Consultancies that do one-time cyber assessments | Any | 3–8 |

**Known K-12 MSP categories to research:**
- CoSN exhibitor list (cosn.org) — most K-12-focused technology vendors attend
- CETPA (California Ed Tech Professionals) corporate members
- TCEA (Texas Computer Education Association) vendor list
- State-specific purchasing co-op approved vendor lists (often include MSPs)
- LinkedIn: search "K-12 managed services" + state name

---

### MSP Outreach Sequence

**Week 1 — Research**
- Identify 5 named MSPs that fit the ideal profile
- Find the decision-maker: typically "Director of Managed Services," "VP of Education Technology," or the founder
- Find their LinkedIn, company email format, and any public case studies they've published

**Week 2 — Cold Outreach (Email #1)**

Subject: `K-12 attack path tool — 15% margin, zero integration work`

> Hi [Name],
>
> I run PathDefend — the only attack path intelligence platform built specifically for K-12 districts. We map how an attacker moves from a student Chromebook to the PowerSchool database using data your districts already have (Defender, Tenable, Meraki, AD exports).
>
> We're building our MSP channel. Partners earn 15% on all district ARR and get a single management portal for all their districts.
>
> If you manage K-12 districts, this is probably a 15-minute conversation worth having — especially with SLCGP renewal windows coming in October.
>
> Worth a quick call?

**Week 3 — Follow-up (Email #2 if no reply)**

Subject: `Re: PathDefend — quick question`

> [Name], one specific question: do any of your districts still have open PowerSchool-style vulnerabilities (unpatched SIS server, flat network between student and server VLANs)?
>
> PathDefend identifies these in under 10 minutes from a Tenable export. Happy to run a live demo on a district's data if that's useful.

**Week 4 — Demo Call**

Structure:
1. (5 min) Ask: which tools does your typical district have? (Defender? Meraki? Tenable?)
2. (15 min) Upload a sample export from one of those tools → show attack path appearing in real time
3. (5 min) Show partner portal — how they'd manage multiple districts from one dashboard
4. (5 min) Walk through economics: 15% margin, grant invoice support, co-branded reports

**Key demo moment:** Upload the Tenable sample file → watch K-12 attack path AP-K12-003 (PowerSchool-style) appear. This is the moment that converts MSPs. They've been telling their districts they need to fix this — PathDefend proves they were right.

**Week 6 — Partner Agreement**

Send a simple 2-page reseller agreement covering:
- 15% margin on district ARR, invoiced monthly
- PathDefend owns the district relationship for support/product; MSP owns the sales relationship
- Co-marketing rights (MSP can use PathDefend in their own marketing)
- 90-day termination clause (no long lock-in)
- Data: MSP cannot access district scan data without the district's permission

---

### MSP Partner Success Playbook

Once an MSP signs, the first 90 days determine whether they activate or go dormant.

**Days 1–14: First District Onboarded**
- PathDefend assigns the MSP a dedicated partner success contact (initially the founder)
- Schedule a 1-hour joint call with the MSP + their first target district
- PathDefend runs the first upload live on the call — the MSP watches and learns
- Goal: one district live within 14 days of partner agreement signing

**Days 15–60: First 3 Districts**
- MSP runs the next 2 onboardings solo with PathDefend available on Slack
- PathDefend provides co-branded sales deck (MSP logo, PathDefend logo) for the MSP to use in their own client conversations
- Monthly partner check-in call: what's working, what friction exists

**Days 60–90: MSP Sells Independently**
- MSP should be able to pitch, demo, and onboard a new district without PathDefend on the call
- PathDefend provides SLCGP grant language the MSP can drop into client grant applications
- Quarterly business review: district count, ARR, pipeline

**Activation benchmark:** An MSP who brings in 3+ districts in the first 90 days will grow to 10+ districts in Year 1. An MSP who brings 0 districts in 90 days will never activate — move on.

---

### MSP Channel Milestones

| Date | Milestone |
|------|-----------|
| 2026-10-01 | First MSP partner agreement signed |
| 2026-12-31 | 3 MSP partners, 15 districts total |
| 2027-03-01 | 8 MSP partners; present MSP program at CoSN 2027 |
| 2027-06-30 | 15 MSP partners, 100 districts |
| 2027-12-31 | 25 MSP partners, 200 districts |
| 2028-12-31 | 50 MSP partners, 500+ districts, $3M+ ARR |

---

## Growth Lever #2 — SLCGP Grant Cycle

SLCGP (State and Local Cybersecurity Grant Program) is the single largest budget unlock for K-12 cybersecurity. Districts apply each October; awards arrive each April.

**The play:** Get PathDefend listed as a recommended vendor before October applications. Help districts write PathDefend into their grant narrative. When April awards arrive, those districts have pre-approved budget and PathDefend is already named.

**MSP synergy:** MSPs help their districts write grant applications. If PathDefend provides grant language to the MSP, the MSP inserts it into every district application they touch. One piece of content → dozens of grant applications.

**Grant language template (include in MSP partner kit):**

> *"[District Name] will deploy PathDefend, an attack path intelligence platform purpose-built for K-12 districts, to continuously map attacker movement across our heterogeneous security environment (Microsoft Defender, Google Workspace MDM, FortiGate firewall, Active Directory, and PowerSchool SIS). PathDefend ingests exports from existing tools — no new agents required — and produces a prioritized attack path map for the Superintendent and Board. Estimated cost: $4.00 per managed device per year."*

**Timeline:** Submit SLCGP vendor listing by September 2026 for October 2026 application window.

---

## Growth Lever #3 — State Purchasing Co-ops

Getting on a state purchasing cooperative eliminates competitive bidding for every district in that state. Once listed, any district can purchase PathDefend with a purchase order — no RFP, no board approval process.

**Priority states:**

| State | Co-op | Districts | Notes |
|-------|-------|-----------|-------|
| California | CALNET / CMAS | 1,000+ | Largest state, highest SLCGP activity |
| Texas | DIR | 1,200+ | Large rural district base, strong MSP ecosystem |
| Florida | MyFloridaMarketPlace | 67 large county districts | Fewer districts, very large each |
| Ohio | OEPA | 600+ | High grant participation rate |

**Timeline:** File applications Q1 2027. Approval takes 6–12 months. Plan for Q3–Q4 2027 activation.

**MSP synergy:** MSPs prefer purchasing co-op vendors because it removes procurement friction from their client conversations. Being on CALNET makes every California MSP conversation 10x easier.

---

## Growth Lever #4 — Conferences

**CoSN (Consortium for School Networking)** — the primary K-12 IT leadership conference. Attended by CTOs and IT directors from the largest districts.

- CoSN 2027: arrive with 10+ signed districts and the MSP program launched
- Speaking slot pitch: "Cross-vendor attack paths in K-12: what the PowerSchool breach actually looked like inside a district network"
- Booth goal: not to sell districts directly, but to recruit MSPs and get introductions to state ed-tech co-op administrators

**State conferences (higher ROI than CoSN for Year 1):**
- CETPA (California) — October annually
- TCEA (Texas) — February annually
- FETC (Florida) — January annually

These are smaller, regional, and the attendees are exactly the MSPs and IT directors who make purchasing decisions. PathDefend can be a notable presence at CETPA 2027 for a fraction of the cost of CoSN.

---

## Growth Lever #5 — Geographic Concentration

Resist the temptation to spread across all 50 states in Year 1. Geographic concentration produces three compounding effects:

1. **Word of mouth travels fast in regional K-12 networks.** IT directors in the same county or region attend the same state conferences, are in the same listservs, and call each other when something works.
2. **MSPs are regional by nature.** A California MSP has no interest in Texas districts. Building density in California first means PathDefend can offer MSPs a realistic district pipeline.
3. **State grant cycles are state-specific.** California SLCGP applications have the same deadline. Helping 20 California districts apply simultaneously creates a cohort that awards simultaneously.

**Year 1 geography: California first.** Central Valley (Fresno, Bakersfield, Stockton), Bay Area suburbs (East Bay, South Bay, Peninsula), and San Diego County. These regions have dense district concentration, high SLCGP participation, and active MSP ecosystems.

**Year 2 expansion: Texas + Ohio.** Texas for scale (1,200+ districts), Ohio for grant leadership.

---

## Three-Year Timeline

### Year 1 — Prove It (0 → 20 districts)

- Complete AI tenant 13-week PASS streak → gate to first paying customer
- Sign first MSP partner by October 2026
- Submit SLCGP vendor listing before October 2026 application window
- 3 MSP partners, 15 districts by December 2026
- File California CALNET application Q4 2026
- Attend CETPA October 2026

**Year 1 ARR target:** $120K–$180K (20 districts × $6K avg)

### Year 2 — Scale the Machine (20 → 200 districts)

- 15 MSP partners by mid-2027
- SLCGP April 2027 awards unlock grant-funded districts already in pipeline
- CALNET listing approved → California MSP conversations close faster
- CoSN 2027: recruit 10 new MSP partners, 5 new state co-op conversations
- Texas DIR application filed

**Year 2 ARR target:** $800K–$1.2M (150–200 districts, larger districts mixing in)

### Year 3 — Dominate (200 → 500 districts)

- 50 MSP partners covering 500+ districts
- Texas DIR listing approved → Texas MSP channel activated
- Board Report feature ships → churn drops to near zero
- PathDefend is the default recommendation in the K-12 MSP community

**Year 3 ARR target:** $3M–$8M (500 districts, blended avg $6K–$16K)

---

## Business Prospects Assessment

### PathDefend Never Has to Face Schools Directly

The single most underappreciated structural advantage of this model: PathDefend sells to MSPs. MSPs sell to schools. PathDefend never enters the school procurement process.

Selling directly to schools means:
- Board approval cycles lasting months
- Procurement committees and RFP requirements
- State purchasing vehicle requirements
- IT director turnover mid-process
- Budget cycles that only open in July

Selling to MSPs means one technical decision-maker, no procurement committee, and a fast cycle because MSPs understand the product immediately. The MSP handles board presentations, onboarding, and uploads. PathDefend stays out of all of it.

**The actual sales motion at scale:**
```
PathDefend  →  signs 50 MSP partners  (1 salesperson, 2–3 year job)
MSP         →  brings 10 districts each
Result      →  500 districts, PathDefend never spoke to a school
```

---

### Unit Economics at Every Stage

| Stage | MSP Partners | Districts | Gross ARR | PathDefend Net (80%) | Team Size |
|-------|-------------|-----------|-----------|----------------------|-----------|
| Seed | 5 | 40 | $240K | $192K | 1–2 people |
| Early | 15 | 150 | $900K | $720K | 3–5 people |
| Growth | 35 | 490 | $2.9M | $2.3M | 8–12 people |
| Scale | 50 | 700 | $4.2M | $3.4M | 15–20 people |

PathDefend keeps 80% of every dollar after the 20% MSP commission. Gross margins after hosting, Claude API costs, and support run approximately 70–75%. This is a high-margin SaaS business that scales headcount slowly.

**$1M ARR is reachable with a two-person company.** 15 MSP partners, 150 districts, $900K gross ARR. That is a sustainable, profitable business before raising a single dollar of venture funding.

---

### Why the Economics Are Unusually Strong

**1. CAC approaches zero per district.**
PathDefend acquires MSPs, not districts. The customer acquisition cost of each district is shared across every district that MSP ever brings — it compounds to near zero over a multi-year partnership. One MSP relationship that brings 10 districts has a per-district CAC of roughly $200–400. Direct district sales would run $3,000–8,000 per district.

**2. Churn is blocked from three directions.**
- School owns the subscription → survives MSP changes
- MSP earns commission → has financial incentive to keep districts on PathDefend
- Grant funding pays the bill → district budget isn't the churn trigger

**3. Expansion revenue is automatic.**
Districts add devices. The subscription grows. MSP commission grows. No upsell motion required.

**4. MSPs benefit twice — commission and labor savings.**

| Districts Managed | Annual Commission (20%) | Hours Saved/Year | Value of Saved Hours (@$75/hr) | Total MSP Benefit |
|------------------|--------------------------|-----------------|---------------------------------|-------------------|
| 5 | $6,000 | 120 hrs | $9,000 | **$15,000** |
| 10 | $12,000 | 240 hrs | $18,000 | **$30,000** |
| 20 | $24,000 | 480 hrs | $36,000 | **$60,000** |
| 50 | $60,000 | 1,200 hrs | $90,000 | **$150,000** |

At 50 districts managed, the MSP captures $150,000/year in combined value from a tool they don't pay for. That is not a vendor relationship — that is a business line. MSPs with that level of benefit become active advocates, not passive resellers.

**5. The competitive moat is structural, not feature-based.**
CrowdStrike and Microsoft cannot replicate cross-vendor attack path correlation without undermining their own product margins. Their business model requires keeping data inside their silo. PathDefend's vendor neutrality is the product — and no incumbent can replicate it without destroying their own revenue model.

---

### Honest Risks

| Risk | Assessment |
|------|-----------|
| **MSP activation rate** | Not every signed MSP converts districts. Budget for 50% activation rate. The ones who activate compound fast — focus energy there, cut dormant partners at 90 days. |
| **First 5 MSPs are the hardest** | No proof points, no case studies yet. Founder closes these personally. Once 3 MSPs have active districts, the social proof sells the next 10. |
| **SLCGP dependency** | If Congress cuts K-12 cyber funding, urgency drops. Mitigate by closing districts on direct budget, not exclusively grant money. |
| **CrowdStrike enters K-12** | They won't discount to K-12 budget levels, and they can't solve the cross-vendor problem without neutral positioning. Price and neutrality win. |

---

| Risk | Mitigation |
|------|-----------|
| MSP signs but never activates | 90-day activation benchmark — cut dormant partners, focus on active ones |
| SLCGP funding cut by Congress | Diversify: state grants, E-Rate, direct district budget |
| CrowdStrike launches K-12 SKU | Compete on cross-vendor coverage and price; CrowdStrike won't discount to K-12 budget levels |
| Long sales cycles (>6 months) | MSPs already have trust relationships — they close in weeks, not months |
| IT director churn kills account | MSP-managed accounts survive IT director turnover; MSP owns the relationship |
| AI chatbot cost scaling | Tiered model: Haiku for 80% of queries, Sonnet only for deep analysis (already implemented) |

---

## The Number That Matters

**50 MSP partners × 10 districts avg × 1,500 devices × $4 = $3M ARR**

That is the conservative floor at 500 districts via the MSP channel. Each MSP partner added compounds — they bring existing district relationships, handle renewals, and recruit adjacent districts through word-of-mouth. The MSP channel is the only path where PathDefend can reach 500 districts without a 50-person sales team.

500 districts is 10% of the addressable market. It is not the end state. It is the proof point that enables Phase 3 expansion into local government, healthcare, and higher education — using the same MSP channel model, with new vertical-specific templates.
