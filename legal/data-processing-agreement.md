# Data Processing Agreement

**PathDefend, Inc.**
Last Updated: July 1, 2026

---

This Data Processing Agreement ("DPA") is entered into between PathDefend, Inc. ("PathDefend," "Processor") and the school district or educational institution identified in the applicable Order Form ("District," "Controller"). This DPA is incorporated into and forms part of the Subscription Agreement between the parties.

---

## 1. Definitions

**"Applicable Privacy Law"** means all applicable laws and regulations relating to data protection and privacy, including FERPA, COPPA, CCPA/CPRA, and applicable state student privacy laws.

**"Data Breach"** means any confirmed accidental or unlawful destruction, loss, alteration, unauthorized disclosure of, or unauthorized access to, District Data.

**"District Data"** means all personal data, Security Data, and Student Data submitted to the Services by or on behalf of the District.

**"Personal Data"** means any information relating to an identified or identifiable natural person.

**"Processing"** means any operation performed on District Data, including collection, storage, use, disclosure, deletion, and destruction.

**"Security Data"** means security telemetry, scan files, vulnerability data, and related security findings uploaded to the Services.

**"Student Data"** means Personal Data that relates to an identifiable student, including device identifiers, network identifiers, and account identifiers associated with student devices or accounts.

**"Sub-Processor"** means any third party engaged by PathDefend to process District Data.

All other capitalized terms have the meanings given in the Subscription Agreement.

---

## 2. Scope and Roles

**2.1 Controller and Processor.** The District is the Controller of District Data. PathDefend is the Processor. PathDefend processes District Data only on documented instructions from the District, as set forth in this DPA and the Subscription Agreement.

**2.2 Purpose Limitation.** PathDefend processes District Data solely to:
(a) Provide the Services as described in the Subscription Agreement and Documentation;
(b) Comply with applicable law;
(c) Perform internal operations necessary to provide the Services (e.g., security monitoring, backup).

PathDefend will not process District Data for any other purpose, including its own commercial purposes.

**2.3 FERPA School Official.** As set forth in the Subscription Agreement, PathDefend operates as a school official under FERPA for the purpose of providing the Services. PathDefend agrees to:
(a) Use Education Records only as permitted by FERPA and this DPA;
(b) Not further disclose Education Records except as permitted by FERPA and authorized by the District;
(c) Comply with FERPA's requirements applicable to school officials.

---

## 3. Processing Details

| Element | Details |
|---|---|
| **Subject matter** | Cybersecurity attack path analysis for K-12 school districts |
| **Duration** | Subscription term plus deletion period |
| **Nature of processing** | Storage, analysis, aggregation, visualization |
| **Purpose** | Identify and prioritize cybersecurity attack paths in district networks |
| **Types of personal data** | Device identifiers, network identifiers, user account names, email addresses, IP addresses |
| **Categories of data subjects** | District IT staff, district employees, students (device/account identifiers only) |

---

## 4. District Instructions

**4.1 Documented Instructions.** The Subscription Agreement and this DPA constitute the District's documented instructions to PathDefend for processing District Data. The District may provide additional written instructions; PathDefend will follow reasonable instructions that do not conflict with this DPA or applicable law.

**4.2 Unlawful Instructions.** If PathDefend reasonably determines that an instruction violates applicable law, PathDefend will promptly notify the District and may decline to follow the instruction until the parties agree on a lawful alternative.

---

## 5. PathDefend Obligations

**5.1 Confidentiality.** PathDefend will ensure that personnel authorized to process District Data are bound by appropriate confidentiality obligations.

**5.2 Security.** PathDefend will implement and maintain appropriate technical and organizational measures to protect District Data against unauthorized or unlawful processing and against accidental loss, destruction, or damage, as further described in Section 6.

**5.3 Sub-Processors.** PathDefend will not engage Sub-Processors to process District Data without the District's prior authorization. PathDefend's current list of authorized Sub-Processors is set forth in Annex 1. PathDefend will notify the District at least 30 days before engaging a new Sub-Processor. If the District reasonably objects to a new Sub-Processor, PathDefend will work in good faith to provide an alternative; if no alternative is available, either party may terminate the applicable Order Form.

**5.4 Assistance.** PathDefend will provide reasonable assistance to the District in:
(a) Responding to requests from individuals to exercise their rights under applicable privacy law;
(b) Conducting data protection impact assessments;
(c) Responding to Data Breaches.

**5.5 Records.** PathDefend will maintain records of processing activities as required by applicable law.

---

## 6. Security Measures

PathDefend implements the following technical and organizational security measures:

### 6.1 Organizational Measures
- Designated security and privacy point of contact
- Employee security training and awareness
- Background checks for employees with access to District Data
- Access reviews and de-provisioning procedures
- Incident response plan

### 6.2 Technical Measures
- **Encryption in transit:** TLS 1.2+ for all data in transit
- **Encryption at rest:** AES-256 for all stored data
- **Access control:** Role-based access control (RBAC); least-privilege principle
- **Authentication:** Multi-factor authentication for PathDefend personnel accessing production systems
- **Network security:** VPC isolation, security groups, WAF
- **Logging and monitoring:** Audit logging of access to District Data; security event monitoring
- **Vulnerability management:** Regular vulnerability scans and patch management
- **Backup:** Regular encrypted backups with tested restoration procedures

### 6.3 Infrastructure
- Hosted on Amazon Web Services (AWS) in the United States (us-west-2 region)
- AWS is SOC 2 Type II certified and maintains its own comprehensive security program

---

## 7. Data Breach Notification

**7.1 Notification.** Upon becoming aware of a confirmed Data Breach affecting District Data, PathDefend will notify the District without undue delay and in any event within 72 hours.

**7.2 Notification Content.** PathDefend's breach notification will include, to the extent available:
(a) The nature of the Data Breach, including categories and approximate number of data subjects affected;
(b) The categories and approximate volume of District Data affected;
(c) The likely consequences of the Data Breach;
(d) Measures PathDefend has taken or proposes to take to address the Data Breach.

**7.3 District Obligations.** The District is responsible for notifying affected students, parents, and regulators as required by applicable law. PathDefend will provide reasonable assistance.

**7.4 Cooperation.** PathDefend will cooperate fully with the District's investigation and response to a Data Breach.

---

## 8. Deletion and Return of Data

**8.1 Return.** Upon written request, PathDefend will provide the District with an export of its District Data in a standard format within 30 days.

**8.2 Deletion.** Upon termination of the Subscription Agreement or earlier written request, PathDefend will:
(a) Delete all District Data from its systems within 30 days;
(b) Instruct Sub-Processors to delete District Data;
(c) Provide written confirmation of deletion to the District within 10 business days of completing deletion.

**8.3 Retention Exceptions.** PathDefend may retain District Data beyond the deletion period only to the extent required by applicable law, in which case PathDefend will notify the District and will protect the retained data in accordance with this DPA.

---

## 9. Audit Rights

**9.1 Audit Assistance.** PathDefend will provide the District with information reasonably necessary to demonstrate PathDefend's compliance with this DPA, including responses to questionnaires and completion of standard security assessment forms.

**9.2 Third-Party Audits.** PathDefend will, upon reasonable notice and no more than once per year, make available to the District (or the District's designated auditor) information demonstrating compliance with PathDefend's security obligations. Such audits will be conducted during business hours, will not unreasonably interfere with PathDefend's operations, and will be subject to confidentiality obligations.

**9.3 Certification.** In lieu of an audit, PathDefend may provide a current SOC 2 Type II report or equivalent third-party security assessment, if available.

---

## 10. Student Data Specific Provisions

**10.1 Prohibition on Sale.** PathDefend will not sell Student Data under any circumstances.

**10.2 Prohibition on Advertising.** PathDefend will not use Student Data for targeted advertising or to build profiles for non-educational purposes.

**10.3 COPPA.** PathDefend processes information associated with children under 13 only on behalf of the District and only for the cybersecurity purpose described in this DPA.

**10.4 Aggregate Research Exception.** PathDefend may use de-identified, aggregated data derived from Student Data for cybersecurity research and product improvement, provided that the data cannot reasonably be used to identify the District or any individual student.

---

## 11. International Transfers

PathDefend processes District Data in the United States. PathDefend will not transfer District Data outside the United States without the District's prior written consent, except as required by law.

---

## 12. Term and Termination

This DPA remains in effect for the duration of the Subscription Agreement. The obligations in Sections 5, 6, 7, 8, and 10 survive termination.

---

## 13. Order of Precedence

In the event of conflict between this DPA and the Subscription Agreement with respect to data protection matters, this DPA controls.

---

## Annex 1 — Authorized Sub-Processors

| Sub-Processor | Location | Purpose |
|---|---|---|
| Amazon Web Services, Inc. | United States | Cloud infrastructure, hosting, database |
| Stripe, Inc. (or equivalent) | United States | Payment processing (billing data only) |
| Postmark / ActiveCampaign (or equivalent) | United States | Transactional and product email |

PathDefend will update this Annex when Sub-Processors are added or removed, with 30 days' advance notice to Districts.

---

## Annex 2 — Processing Instructions Summary

**Permitted processing activities:**
- Ingestion and parsing of uploaded scan files
- Storage of parsed security findings in encrypted databases
- Attack path analysis and risk scoring
- Generation of reports and visualizations for Authorized Users
- Backup and disaster recovery operations
- Security monitoring and logging

**Prohibited processing activities:**
- Sale or rental of District Data
- Use of Student Data for advertising or commercial profiling
- Transfer of District Data to unauthorized Sub-Processors
- Processing outside the United States without District consent
- Any processing not necessary to provide the Services
