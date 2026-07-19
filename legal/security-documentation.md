# Security Documentation

**PathDefend, Inc.**
Last Updated: July 1, 2026

---

This document describes PathDefend's security program and the technical and organizational measures in place to protect District data. It is provided to school districts and educational institutions to support their vendor security assessment processes.

---

## 1. Overview

PathDefend is a cloud-based cybersecurity attack path analysis platform built exclusively for K-12 school districts. We host the Services on Amazon Web Services (AWS) in the United States (us-west-2 / Oregon region). We do not operate any on-premises infrastructure.

PathDefend is designed on the principle that district data should never leave U.S. infrastructure and should be accessible only to authorized district personnel and authorized PathDefend support staff.

---

## 2. Infrastructure and Hosting

### 2.1 Cloud Provider

| Element | Details |
|---|---|
| Provider | Amazon Web Services (AWS) |
| Region | us-west-2 (Oregon, United States) |
| Certifications | AWS is SOC 1/2/3, ISO 27001, FedRAMP Authorized |

### 2.2 Network Architecture

PathDefend deploys all services within an AWS Virtual Private Cloud (VPC) with the following isolation:

- **Public subnets:** Load balancers only (HTTPS termination)
- **Private subnets:** Application servers (ECS Fargate containers)
- **Isolated subnets:** Databases (RDS PostgreSQL, Neo4j) — no internet access
- **Security groups:** Least-privilege inbound/outbound rules per service
- **WAF:** AWS Web Application Firewall on all public-facing endpoints

No database or internal service is directly accessible from the internet.

### 2.3 Compute

- **Application:** AWS ECS Fargate (serverless containers) — no persistent EC2 instances
- **Scan processing:** AWS Lambda functions for event-driven workloads
- **Container images:** Scanned for vulnerabilities before deployment

---

## 3. Data Security

### 3.1 Encryption in Transit

- All communication between users and PathDefend is encrypted using TLS 1.2 or higher
- HTTP requests are automatically redirected to HTTPS
- Internal service-to-service communication within the VPC uses encrypted channels
- TLS certificates are managed via AWS Certificate Manager (ACM) with automatic renewal

### 3.2 Encryption at Rest

| Data Store | Encryption |
|---|---|
| RDS PostgreSQL (scan metadata, user records) | AES-256 (AWS-managed KMS key) |
| Neo4j graph database (attack paths) | AES-256 (AWS-managed KMS key) |
| S3 (scan file storage, if applicable) | AES-256 (SSE-S3) |
| Secrets (API keys, database passwords) | AWS Secrets Manager (AES-256) |

### 3.3 Data Isolation

- Each school district's data is logically isolated by `tenant_id`
- All database queries include tenant-scoped filters enforced at the application layer
- Cross-tenant data access is architecturally prevented

---

## 4. Access Control

### 4.1 District User Access

- Authentication via AWS Cognito (OAuth 2.0 / OIDC)
- Email-based identity with optional MFA (TOTP authenticator app)
- Role-based access control (RBAC): Owner, Admin, Analyst, Viewer
- Session tokens expire after 1 hour; refresh tokens expire after 30 days
- Password policy: minimum 12 characters, uppercase, lowercase, number, and symbol required

### 4.2 PathDefend Employee Access

- Production environment access is limited to authorized engineering and support personnel
- Access requires MFA
- All access to production systems is logged and auditable
- Access rights are reviewed quarterly and revoked upon offboarding
- PathDefend employees access District data only when necessary to provide support and only with appropriate authorization

### 4.3 API Security

- All API endpoints require authentication (Bearer token)
- API rate limiting is enforced to prevent abuse
- Sensitive administrative operations require elevated role permissions

---

## 5. Application Security

### 5.1 Secure Development

- Security review is part of the development process for new features
- Code changes require peer review before deployment
- Dependency vulnerability scanning on every build
- Secrets are never stored in code or container images; all secrets use AWS Secrets Manager or SSM Parameter Store

### 5.2 Vulnerability Management

- Regular vulnerability scanning of infrastructure and application components
- Critical vulnerabilities are remediated within 7 days of discovery
- High vulnerabilities are remediated within 30 days
- Security patches for operating systems and dependencies are applied on a regular schedule

### 5.3 Penetration Testing

PathDefend conducts or commissions periodic penetration tests of the application and infrastructure. Test findings are remediated according to severity.

---

## 6. Operational Security

### 6.1 Logging and Monitoring

- All API requests are logged with timestamp, user, tenant, endpoint, and response code
- Security events (failed authentications, access denials, unusual activity) trigger automated alerts
- Logs are retained for a minimum of 12 months
- Log access is restricted to authorized security personnel

### 6.2 Backup and Recovery

- Database backups are performed daily with 7-day retention
- Backups are encrypted and stored in a separate AWS region
- Backup restoration is tested periodically
- Recovery Time Objective (RTO): 4 hours
- Recovery Point Objective (RPO): 24 hours

### 6.3 Availability

- Target availability: 99.5% per calendar month
- Scheduled maintenance is communicated with at least 48 hours' notice and performed during low-traffic windows
- PathDefend uses AWS-managed services (RDS, ECS) with built-in high availability across multiple Availability Zones

---

## 7. Incident Response

### 7.1 Incident Response Plan

PathDefend maintains a documented incident response plan that covers:
- Detection and classification of security incidents
- Containment and eradication procedures
- Communication protocols (internal and external)
- Post-incident review and remediation

### 7.2 Breach Notification

In the event of a confirmed data breach affecting District data:

- PathDefend will notify affected Districts within **72 hours** of confirming the breach
- Notification will include the nature of the breach, data affected, steps taken, and recommended District actions
- PathDefend will provide ongoing updates as the investigation progresses
- PathDefend will cooperate with District investigations and regulatory inquiries

---

## 8. Vendor and Sub-Processor Management

PathDefend uses a limited number of third-party sub-processors to provide the Services:

| Sub-Processor | Purpose | Location |
|---|---|---|
| Amazon Web Services | Infrastructure | United States |
| Stripe (or equivalent) | Payment processing | United States |
| Postmark (or equivalent) | Transactional email | United States |

All sub-processors are:
- Contractually required to maintain appropriate security standards
- Located in the United States (District data is not transferred internationally)
- Subject to PathDefend's vendor security review

---

## 9. Physical Security

PathDefend does not operate its own data centers. Physical security is managed by AWS, which maintains industry-leading physical security controls at its facilities including 24/7 security staff, perimeter controls, surveillance, and access management. AWS physical security practices are documented at aws.amazon.com/compliance.

PathDefend employees work remotely. Endpoint devices used to access production systems are required to have:
- Full disk encryption
- Screen lock with timeout
- Current security patches
- Approved security software

---

## 10. Compliance and Certifications

| Framework | Status |
|---|---|
| FERPA | Compliant — school official designation in all customer agreements |
| COPPA | Compliant — no direct collection from children |
| CCPA/CPRA | Compliant — see California Addendum |
| SOC 2 Type II | In progress — target certification date: [TBD] |
| AWS infrastructure | SOC 2 Type II, ISO 27001, FedRAMP |

PathDefend's cloud infrastructure (AWS) holds comprehensive certifications. PathDefend's application-level SOC 2 Type II audit is planned as a Phase 2 milestone.

---

## 11. Security Contact

To report a security vulnerability or concern:

**Email:** security@pathdefend.com

PathDefend operates a responsible disclosure policy. We ask that security researchers contact us before public disclosure to allow time for remediation.

---

## 12. Document Currency

This document is reviewed and updated at least annually and after material changes to PathDefend's security program. Districts may request the most current version at any time.

Last security review: July 1, 2026
Next scheduled review: July 1, 2027
