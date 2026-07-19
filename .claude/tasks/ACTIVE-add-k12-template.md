# TASK: Add K-12 school district industry template
STATUS: ACTIVE
TEAM: BACKEND + FRONTEND
CREATED: 2026-06-27
BLOCKED_BY: nothing
PRIORITY: HIGH — first target market has no template

## Objective

No template exists for school districts, which is PathDefend's first go-to-market target. K-12 districts get hit in predictable ways. A template helps a district administrator understand their specific attack surface in 5 minutes instead of building a graph from scratch.

## Context

- Seed file: `backend/app/seed.py` — add new entry to `TEMPLATES` list
- Template load endpoint: `backend/app/api/v1/endpoints/templates.py` → `POST /templates/{id}/load`
- Frontend templates page: `frontend/app/(dashboard)/templates/page.tsx`
- Read first: `docs/backend.md` (Seeding section), `docs/api.md` (templates endpoints)

## K-12 Template Specification

### Template Metadata
```python
{
    "name": "K-12 School District",
    "industry": "Education",
    "description": "Common attack surface for public school districts — covers student information systems, Active Directory, staff and student endpoints, Chromebook MDM, LMS, and vendor VPN access.",
    "compliance_frameworks": ["FERPA", "NIST CSF", "CISA K-12"]
}
```

### Nodes to Include
| Node | Type | Notes |
|------|------|-------|
| Student Information System (SIS) | Database | PowerSchool, Infinite Campus, etc. |
| Active Directory / Azure AD | IdentityProvider | Staff and admin accounts |
| Staff Endpoints | Endpoint | Windows laptops, admin workstations |
| Student Endpoints | Endpoint | Chromebooks, shared lab PCs |
| Chromebook MDM | ManagementPlatform | Google Admin Console |
| Learning Management System (LMS) | WebApp | Canvas, Schoology, Google Classroom |
| Vendor VPN | NetworkAccess | Third-party ed-tech vendor remote access |
| File Servers / SharePoint | Storage | Curriculum, personnel records |
| Email (Google Workspace / M365) | Communication | Staff and admin email |
| Network (District WAN) | Network | Connects all campuses |

### Attack Paths to Model
1. **Phishing → Staff Laptop → AD → SIS** (FERPA data exfiltration)
   - Entry: Staff Endpoint (phishing)
   - Pivot: Active Directory (credential theft)
   - Target: Student Information System (FERPA records)
   - MITRE: T1566 (Phishing), T1078 (Valid Accounts), T1003 (Credential Dumping)

2. **Vendor VPN → Lateral Movement → File Servers → Ransomware**
   - Entry: Vendor VPN (compromised third party)
   - Pivot: Network (insufficient segmentation)
   - Target: File Servers (encrypt and ransom)
   - MITRE: T1133 (External Remote Services), T1021 (Remote Services), T1486 (Data Encrypted for Impact)

3. **Unpatched SIS → Direct Database Access**
   - Entry: Student Information System (unpatched vulnerability)
   - Target: Database (direct record access)
   - Reference: PowerSchool breach, December 2024
   - MITRE: T1190 (Exploit Public-Facing Application)

4. **Student Device → Network Pivot → Administrative Systems**
   - Entry: Student Endpoint (student-controlled device)
   - Pivot: District Network (flat network, insufficient VLAN segmentation)
   - Target: Staff Endpoints / SIS
   - MITRE: T1021 (Remote Services), T1046 (Network Service Discovery)

### Compliance Mappings
- **FERPA:** Findings that expose student records (SIS, LMS, email with student data)
- **NIST CSF:** Map each finding to Identify / Protect / Detect / Respond / Recover
- **CISA K-12:** Reference CISA's K-12 Cybersecurity Act guidance and top threat vectors

## Acceptance Criteria

### Backend
- [ ] K-12 template entry added to `backend/app/seed.py`
- [ ] Template includes all nodes and attack paths above
- [ ] Compliance framework tags: `["FERPA", "NIST CSF", "CISA K-12"]`
- [ ] `POST /templates/{id}/load` writes nodes and edges to Neo4j correctly
- [ ] Seeding is idempotent — running seed twice doesn't duplicate the template

### Frontend
- [ ] K-12 template appears on the templates page (once page is wired to API)
- [ ] Template card shows name, industry, description, and compliance frameworks
- [ ] "Use Template" loads the graph and navigates to the scan/graph view

### Content
- [ ] All 4 attack paths modeled
- [ ] MITRE technique IDs referenced
- [ ] Compliance framework mappings documented in template metadata or node annotations

## Notes

<!-- Check how existing templates (if any) structure their node/edge data before implementing -->
