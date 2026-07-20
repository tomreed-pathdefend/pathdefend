# Cedar Falls Unified School District — Physical Layout

This document defines the authoritative physical organization of the district. Every device hostname, IP address, VLAN assignment, and network zone in the simulation derives from this layout. Nothing is invented at generation time — everything traces back to a room in a building.

---

## Site Codes

| Code | Site | Address | Type |
|------|------|---------|------|
| `DO` | District Office & Technology Center | 1800 Edgewood Dr, Cedar Falls, IA 50613 | Admin |
| `CFHS` | Cedar Falls High School | 1801 Overman Ave, Cedar Falls, IA 50613 | High School (9–12) |
| `CFMS` | Cedar Falls Middle School | 1235 W 1st St, Cedar Falls, IA 50613 | Middle School (6–8) |
| `PJHS` | Peet Junior High | 1304 W 8th St, Cedar Falls, IA 50613 | Junior High (7–8) |
| `HES` | Hansen Elementary | 614 Clay St, Cedar Falls, IA 50613 | Elementary (K–5) |
| `LES` | Lincoln Elementary | 615 Lincoln Ave, Cedar Falls, IA 50613 | Elementary (K–5) |
| `OHES` | Orchard Hill Elementary | 1002 Orchard Dr, Cedar Falls, IA 50613 | Elementary (K–5) |

---

## Room Numbering Convention

- **High school / middle school / junior high:** 3-digit numbers — first digit = floor, next two = room sequence on that floor (e.g., `101` = Floor 1 Room 01, `215` = Floor 2 Room 15)
- **Elementary schools:** 2-digit numbers — sequential from front of building to back (e.g., `01`, `02`)
- **District Office:** Named rooms (e.g., `SERVER-ROOM`, `IT-OFFICE`, `SUPER-OFFICE`)
- **Specialty rooms:** Named suffixes — `LIB` (library), `GYM`, `CAF` (cafeteria), `LAB` (computer lab), `AUD` (auditorium), `MEDIA` (media center), `CONF` (conference), `COUNS` (counseling), `NURSE`, `IDF` (network closet), `MDF` (main distribution frame)

---

## Network Zone Assignments

Every device's IP address and VLAN are determined by site and role:

| Zone | VLAN | Subnet | Who |
|------|------|--------|-----|
| Server | 10 | 10.1.1.0/24 | All 8 servers (District Office only) |
| Staff | 20 | 10.1.0.0/16 | Staff laptops, all sites |
| Student | 30 | 10.2.0.0/16 | Chromebooks, all sites |
| Management | 40 | 10.4.0.0/24 | Meraki devices (management plane) |
| Guest | 50 | 10.3.0.0/16 | Visitor WiFi (isolated) |
| Printers | 60 | 10.5.0.0/24 | Network printers, all sites |

**Staff IP allocation by site (within 10.1.0.0/16):**

| Site | Staff Subnet | Range |
|------|-------------|-------|
| DO | 10.1.10.0/24 | 10.1.10.1 – 10.1.10.45 |
| CFHS | 10.1.20.0/24 | 10.1.20.1 – 10.1.20.95 |
| CFMS | 10.1.30.0/24 | 10.1.30.1 – 10.1.30.65 |
| PJHS | 10.1.40.0/24 | 10.1.40.1 – 10.1.40.55 |
| HES | 10.1.50.0/24 | 10.1.50.1 – 10.1.50.42 |
| LES | 10.1.60.0/24 | 10.1.60.1 – 10.1.60.40 |
| OHES | 10.1.70.0/24 | 10.1.70.1 – 10.1.70.38 |

**Student (Chromebook) IP allocation by site (within 10.2.0.0/16):**

| Site | Student Subnet | Range |
|------|---------------|-------|
| CFHS | 10.2.20.0/22 | 10.2.20.1 – 10.2.23.254 (up to 1,022 devices) |
| CFMS | 10.2.30.0/22 | 10.2.30.1 – 10.2.33.254 |
| PJHS | 10.2.40.0/22 | 10.2.40.1 – 10.2.43.254 |
| HES | 10.2.50.0/24 | 10.2.50.1 – 10.2.50.254 |
| LES | 10.2.60.0/24 | 10.2.60.1 – 10.2.60.254 |
| OHES | 10.2.70.0/24 | 10.2.70.1 – 10.2.70.254 |

---

## Site 1: District Office & Technology Center (DO)

**Address:** 1800 Edgewood Dr, Cedar Falls, IA 50613
**Building:** Single-story, ~8,000 sq ft
**Staff:** 45 (Superintendent, Deputy Superintendent, Business Office, HR, IT, Curriculum, Special Ed admin)
**Servers:** All 8 district servers located here (server room)
**Network:** Primary MDF — district WAN gateway, all inter-site routing

### Floor Plan — District Office

```
┌────────────────────────────────────────────────────────────┐
│  RECEPTION / LOBBY                                          │
│  DO-LOBBY                                                   │
├──────────┬──────────┬──────────┬──────────┬────────────────┤
│DO-SUPER  │DO-DEPUTY │DO-CONF-1 │DO-CONF-2 │ DO-BOARD-ROOM  │
│Supt.     │Dep. Supt │Conf Rm 1 │Conf Rm 2 │ Board of Ed    │
│Office    │Office    │          │          │ Meeting Room   │
├──────────┴──────────┼──────────┴──────────┴────────────────┤
│  DO-BUSINESS        │  DO-HR                               │
│  Business Office    │  Human Resources Office              │
│  (Finance, Payroll) │  (5 staff)                          │
├─────────────────────┼──────────────────────────────────────┤
│  DO-CURRICULUM      │  DO-SPED                             │
│  Curriculum Dept    │  Special Education Admin             │
│  (4 staff)          │  (3 staff)                           │
├─────────────────────┴──────────────────────────────────────┤
│  DO-IT-OFFICE                                               │
│  IT Department Office (IT Director + Technician desks)     │
├─────────────────────────────────────────────────────────────┤
│  DO-SERVER-ROOM  (locked, badge access only)                │
│  All 8 servers + MDF network rack + UPS                     │
│  Meraki MX primary + failover, core switch stack            │
└────────────────────────────────────────────────────────────┘
```

### DO Rooms

| Room Code | Room Name | Staff | Notes |
|-----------|-----------|-------|-------|
| `DO-LOBBY` | Reception / Lobby | 2 (receptionist, secretary) | Front desk |
| `DO-SUPER` | Superintendent Office | 1 (Susan Larsen) | Private office |
| `DO-DEPUTY` | Deputy Superintendent Office | 1 (Robert Chen) | Private office |
| `DO-CONF-1` | Conference Room 1 | — | 10-seat meeting room |
| `DO-CONF-2` | Conference Room 2 | — | 6-seat meeting room |
| `DO-BOARD-ROOM` | Board of Education Room | — | 30-seat boardroom, AV setup |
| `DO-BUSINESS` | Business Office | 8 (finance, payroll, purchasing) | Open office |
| `DO-HR` | Human Resources | 5 (HR director + staff) | Open office |
| `DO-CURRICULUM` | Curriculum Department | 4 | Open office |
| `DO-SPED` | Special Education Admin | 3 | Open office |
| `DO-IT-OFFICE` | IT Department Office | 2 (John Doe, Mary Wilson) | IT Director + technician |
| `DO-SERVER-ROOM` | Server Room / MDF | — | Badge access only, 8 servers, network rack |

### DO Network Infrastructure

| Device | Role | Location |
|--------|------|----------|
| `DO-MX-01` | Meraki MX Primary Gateway | DO-SERVER-ROOM |
| `DO-MX-02` | Meraki MX Failover | DO-SERVER-ROOM |
| `DO-SW-CORE-01` | Core switch (uplinks to all site IDFs) | DO-SERVER-ROOM |
| `DO-SW-CORE-02` | Core switch (redundant) | DO-SERVER-ROOM |
| `DO-SW-ACCESS-01` | Access switch (staff endpoints) | DO-SERVER-ROOM |
| `DO-AP-01` | Meraki MR AP (lobby/reception) | DO-LOBBY ceiling |
| `DO-AP-02` | Meraki MR AP (office wing) | DO-BUSINESS/HR area ceiling |
| `DO-AP-03` | Meraki MR AP (board room) | DO-BOARD-ROOM ceiling |

---

## Site 2: Cedar Falls High School (CFHS)

**Address:** 1801 Overman Ave, Cedar Falls, IA 50613
**Building:** Two-story main building + gym/auditorium wing + fieldhouse
**Staff:** 95
**Students:** 1,200 (grades 9–12, ~300 per grade)
**Chromebooks:** 600 (1:1 — one per student)
**Staff laptops:** 95

### Floor Plan — Cedar Falls High School

**Floor 1 — Main Building**
```
┌────────────────────────────────────────────────────────────────────────┐
│  MAIN ENTRANCE / LOBBY                CFHS-LOBBY                       │
├──────────────┬──────────────┬─────────────────────────────────────────┤
│ CFHS-ADMIN   │ CFHS-COUNS   │  MAIN OFFICE WING                       │
│ Principal    │ Counseling   │  ┌──────────┬──────────┬──────────┐      │
│ Office       │ Suite        │  │CFHS-NURSE│CFHS-CONF │CFHS-STOR │      │
│              │ (3 counselors│  │Nurse     │Conf Room │Storage   │      │
│              │ 1 social wkr)│  │Office    │          │          │      │
│              │              │  └──────────┴──────────┴──────────┘      │
├──────────────┴──────────────┴─────────────────────────────────────────┤
│  SCIENCE WING — Floor 1                                                 │
│  ┌──────────┬──────────┬──────────┬──────────┬──────────┬──────────┐  │
│  │CFHS-101  │CFHS-102  │CFHS-103  │CFHS-104  │CFHS-105  │CFHS-106  │  │
│  │Biology   │Chemistry │Physics   │Earth Sci │AP Biology│Prep/Stor │  │
│  │Lab+Class │Lab+Class │Lab+Class │Classroom │Classroom │          │  │
│  └──────────┴──────────┴──────────┴──────────┴──────────┴──────────┘  │
│  ┌──────────┬──────────┬──────────┬──────────┬──────────┐             │
│  │CFHS-107  │CFHS-108  │CFHS-109  │CFHS-110  │CFHS-IDF1 │             │
│  │AP Chem   │AP Physics│Environ.  │Tech Ed   │IDF/Net   │             │
│  │Classroom │Classroom │Science   │Workshop  │Closet    │             │
│  └──────────┴──────────┴──────────┴──────────┴──────────┘             │
├────────────────────────────────────────────────────────────────────────┤
│  ARTS & CTE WING — Floor 1                                              │
│  ┌──────────┬──────────┬──────────┬──────────┬──────────┐             │
│  │CFHS-111  │CFHS-112  │CFHS-113  │CFHS-114  │CFHS-115  │             │
│  │Art Studio│Ceramics  │Music     │Band Room │Drama/    │             │
│  │          │          │Classroom │          │Theater   │             │
│  └──────────┴──────────┴──────────┴──────────┴──────────┘             │
├────────────────────────────────────────────────────────────────────────┤
│  LIBRARY / MEDIA CENTER — Floor 1                                       │
│  CFHS-LIB (open floor plan, 60 seats, 2 study rooms, librarian office) │
├────────────────────────────────────────────────────────────────────────┤
│  CAFETERIA — Floor 1                                                    │
│  CFHS-CAF (400 seats, kitchen, serving area)                           │
└────────────────────────────────────────────────────────────────────────┘
```

**Floor 2 — Main Building**
```
┌────────────────────────────────────────────────────────────────────────┐
│  ENGLISH / SOCIAL STUDIES WING — Floor 2                                │
│  ┌──────────┬──────────┬──────────┬──────────┬──────────┬──────────┐  │
│  │CFHS-201  │CFHS-202  │CFHS-203  │CFHS-204  │CFHS-205  │CFHS-206  │  │
│  │English 9 │English 10│English 11│AP English│English   │AP Lang   │  │
│  │Classroom │Classroom │Classroom │Lit       │Elective  │& Comp    │  │
│  └──────────┴──────────┴──────────┴──────────┴──────────┴──────────┘  │
│  ┌──────────┬──────────┬──────────┬──────────┬──────────┬──────────┐  │
│  │CFHS-207  │CFHS-208  │CFHS-209  │CFHS-210  │CFHS-211  │CFHS-212  │  │
│  │US History│World Hist│Gov/Econ  │AP US His.│AP Gov    │Geography │  │
│  │          │          │          │          │          │          │  │
│  └──────────┴──────────┴──────────┴──────────┴──────────┴──────────┘  │
├────────────────────────────────────────────────────────────────────────┤
│  MATH / COMPUTER SCIENCE WING — Floor 2                                 │
│  ┌──────────┬──────────┬──────────┬──────────┬──────────┬──────────┐  │
│  │CFHS-213  │CFHS-214  │CFHS-215  │CFHS-216  │CFHS-217  │CFHS-218  │  │
│  │Algebra 1 │Geometry  │Algebra 2 │Pre-Calc  │AP Calc   │Statistics│  │
│  │Classroom │Classroom │Classroom │Classroom │AB/BC     │          │  │
│  └──────────┴──────────┴──────────┴──────────┴──────────┴──────────┘  │
│  ┌──────────┬──────────┬──────────┬──────────┐                         │
│  │CFHS-219  │CFHS-220  │CFHS-221  │CFHS-IDF2 │                         │
│  │CS/Coding │AP CS A   │AP CS Prin│IDF/Net   │                         │
│  │Lab       │Lab       │Lab       │Closet    │                         │
│  └──────────┴──────────┴──────────┴──────────┘                         │
├────────────────────────────────────────────────────────────────────────┤
│  WORLD LANGUAGES / ELECTIVES WING — Floor 2                             │
│  ┌──────────┬──────────┬──────────┬──────────┬──────────┐             │
│  │CFHS-222  │CFHS-223  │CFHS-224  │CFHS-225  │CFHS-226  │             │
│  │Spanish 1 │Spanish 2 │French 1  │French 2  │ESL/ELL   │             │
│  │          │          │          │          │Classroom  │             │
│  └──────────┴──────────┴──────────┴──────────┴──────────┘             │
│  ┌──────────┬──────────┬──────────┐                                     │
│  │CFHS-227  │CFHS-228  │CFHS-229  │                                     │
│  │PE Theory │Health    │Business/ │                                     │
│  │Classroom │Classroom │Finance   │                                     │
│  └──────────┴──────────┴──────────┘                                     │
└────────────────────────────────────────────────────────────────────────┘
```

**Gym / Auditorium Wing (ground level, attached)**
```
┌─────────────────┬──────────────────┬──────────────────────────────────┐
│  CFHS-GYM-MAIN  │  CFHS-GYM-AUX   │  CFHS-AUD                        │
│  Main Gym       │  Auxiliary Gym   │  Auditorium (800 seats)           │
│  (basketball,   │  (wrestling,     │  Stage, AV booth                 │
│  volleyball)    │  fitness room)   │                                  │
├─────────────────┴──────────────────┴──────────────────────────────────┤
│  CFHS-LOCKER-M  │  CFHS-LOCKER-F  │  CFHS-PE-OFFICE                  │
│  Male Locker Rm │  Female Locker   │  PE Department Office            │
└─────────────────┴──────────────────┴──────────────────────────────────┘
```

### CFHS Rooms Summary

| Room Code | Name | Type | Staff | Chromebook Cart? |
|-----------|------|------|-------|-----------------|
| `CFHS-LOBBY` | Main Entrance Lobby | Common | — | — |
| `CFHS-ADMIN` | Principal / Admin Office | Office | 4 (principal, APs, secretary) | — |
| `CFHS-COUNS` | Counseling Suite | Office | 5 (3 counselors, social worker, secretary) | — |
| `CFHS-NURSE` | Nurse Office | Office | 1 | — |
| `CFHS-CONF` | Conference Room | Meeting | — | — |
| `CFHS-101`–`CFHS-110` | Science Wing Classrooms | Classroom | 1 teacher each | 30 CBs per room (1:1) |
| `CFHS-111`–`CFHS-115` | Arts & CTE Classrooms | Classroom | 1 teacher each | 30 CBs per room |
| `CFHS-LIB` | Library / Media Center | Library | 1 librarian, 1 aide | 20 CBs at stations |
| `CFHS-CAF` | Cafeteria | Common | 4 (food service) | — |
| `CFHS-201`–`CFHS-229` | Floor 2 Classrooms | Classroom | 1 teacher each | 30 CBs per room (1:1) |
| `CFHS-GYM-MAIN` | Main Gymnasium | Gym | — | — |
| `CFHS-GYM-AUX` | Auxiliary Gymnasium | Gym | — | — |
| `CFHS-AUD` | Auditorium | Theater | — | — |
| `CFHS-PE-OFFICE` | PE Department Office | Office | 3 (PE teachers) | — |
| `CFHS-IDF1` | Network Closet Floor 1 | IDF | — | — |
| `CFHS-IDF2` | Network Closet Floor 2 | IDF | — | — |

### CFHS Network Infrastructure

| Device | Model | Location | Role |
|--------|-------|----------|------|
| `CFHS-SW-01` | Meraki MS225-24 | CFHS-IDF1 | Access switch — Floor 1 east |
| `CFHS-SW-02` | Meraki MS225-24 | CFHS-IDF1 | Access switch — Floor 1 west |
| `CFHS-SW-03` | Meraki MS225-24 | CFHS-IDF2 | Access switch — Floor 2 east |
| `CFHS-SW-04` | Meraki MS225-24 | CFHS-IDF2 | Access switch — Floor 2 west |
| `CFHS-AP-01` | Meraki MR36 | CFHS-LOBBY | Lobby / entrance |
| `CFHS-AP-02` | Meraki MR36 | CFHS-LIB | Library |
| `CFHS-AP-03` | Meraki MR36 | CFHS-CAF | Cafeteria |
| `CFHS-AP-04` | Meraki MR36 | CFHS-101/102 corridor | Science wing corridor F1 |
| `CFHS-AP-05` | Meraki MR36 | CFHS-107/108 corridor | Science wing corridor F1 east |
| `CFHS-AP-06` | Meraki MR36 | CFHS-111/112 corridor | Arts wing corridor |
| `CFHS-AP-07` | Meraki MR36 | CFHS-201/202 corridor | English wing corridor F2 |
| `CFHS-AP-08` | Meraki MR36 | CFHS-213/214 corridor | Math wing corridor F2 |

---

## Site 3: Cedar Falls Middle School (CFMS)

**Address:** 1235 W 1st St, Cedar Falls, IA 50613
**Building:** Two-story main building
**Staff:** 65
**Students:** 800 (grades 6–8, ~267 per grade)
**Chromebooks:** 400 (1:1)
**Staff laptops:** 65

### CFMS Rooms

**Floor 1**

| Room Code | Name | Type | Staff | Notes |
|-----------|------|------|-------|-------|
| `CFMS-LOBBY` | Main Entrance | Common | — | |
| `CFMS-ADMIN` | Principal / Office | Office | 3 (principal, AP, secretary) | |
| `CFMS-COUNS` | Counseling Office | Office | 2 (counselors) | |
| `CFMS-NURSE` | Nurse | Office | 1 | |
| `CFMS-101` | 6th Grade Science | Classroom | 1 | 28 CBs |
| `CFMS-102` | 7th Grade Science | Classroom | 1 | 28 CBs |
| `CFMS-103` | 8th Grade Science | Classroom | 1 | 28 CBs |
| `CFMS-104` | 6th Grade Science (2) | Classroom | 1 | 28 CBs |
| `CFMS-105` | Life Science | Classroom | 1 | 28 CBs |
| `CFMS-106` | Earth Science | Classroom | 1 | 28 CBs |
| `CFMS-107` | Art | Classroom | 1 | 28 CBs |
| `CFMS-108` | Music / Band | Classroom | 1 | 28 CBs |
| `CFMS-109` | Physical Education Theory | Classroom | 1 | 28 CBs |
| `CFMS-110` | Family & Consumer Science | Classroom | 1 | 28 CBs |
| `CFMS-LIB` | Library / Media Center | Library | 1 librarian | 12 CBs at stations |
| `CFMS-CAF` | Cafeteria | Common | 3 food service | |
| `CFMS-GYM` | Gymnasium | Gym | — | |
| `CFMS-IDF1` | Network Closet Floor 1 | IDF | — | |

**Floor 2**

| Room Code | Name | Type | Staff | Notes |
|-----------|------|------|-------|-------|
| `CFMS-201` | 6th Grade Math | Classroom | 1 | 28 CBs |
| `CFMS-202` | 6th Grade Math (2) | Classroom | 1 | 28 CBs |
| `CFMS-203` | 7th Grade Math | Classroom | 1 | 28 CBs |
| `CFMS-204` | 7th Grade Math (2) | Classroom | 1 | 28 CBs |
| `CFMS-205` | 8th Grade Math | Classroom | 1 | 28 CBs |
| `CFMS-206` | 8th Grade Math (2) | Classroom | 1 | 28 CBs |
| `CFMS-207` | 6th Grade ELA | Classroom | 1 | 28 CBs |
| `CFMS-208` | 6th Grade ELA (2) | Classroom | 1 | 28 CBs |
| `CFMS-209` | 7th Grade ELA | Classroom | 1 | 28 CBs |
| `CFMS-210` | 7th Grade ELA (2) | Classroom | 1 | 28 CBs |
| `CFMS-211` | 8th Grade ELA | Classroom | 1 | 28 CBs |
| `CFMS-212` | 8th Grade ELA (2) | Classroom | 1 | 28 CBs |
| `CFMS-213` | Social Studies 6 | Classroom | 1 | 28 CBs |
| `CFMS-214` | Social Studies 7 | Classroom | 1 | 28 CBs |
| `CFMS-215` | Social Studies 8 | Classroom | 1 | 28 CBs |
| `CFMS-216` | Spanish | Classroom | 1 | 28 CBs |
| `CFMS-217` | Special Education | Classroom | 3 (SPED teachers/aides) | |
| `CFMS-218` | ELL / ESL | Classroom | 1 | |
| `CFMS-IDF2` | Network Closet Floor 2 | IDF | — | |

### CFMS Network Infrastructure

| Device | Location | Role |
|--------|----------|------|
| `CFMS-SW-01` | CFMS-IDF1 | Access switch Floor 1 |
| `CFMS-SW-02` | CFMS-IDF1 | Access switch Floor 1 (overflow) |
| `CFMS-SW-03` | CFMS-IDF2 | Access switch Floor 2 |
| `CFMS-AP-01` | CFMS-LOBBY | Lobby |
| `CFMS-AP-02` | CFMS-LIB | Library |
| `CFMS-AP-03` | CFMS-CAF | Cafeteria |
| `CFMS-AP-04` | CFMS-101 corridor | Science wing |
| `CFMS-AP-05` | CFMS-201 corridor | Math/ELA wing F2 east |
| `CFMS-AP-06` | CFMS-209 corridor | Math/ELA wing F2 west |

---

## Site 4: Peet Junior High (PJHS)

**Address:** 1304 W 8th St, Cedar Falls, IA 50613
**Building:** Two-story main building (older 1960s construction)
**Staff:** 55
**Students:** 620 (grades 7–8, ~310 per grade)
**Chromebooks:** 310 (1:1)
**Staff laptops:** 55

### PJHS Rooms

**Floor 1**

| Room Code | Name | Type | Staff | Notes |
|-----------|------|------|-------|-------|
| `PJHS-LOBBY` | Main Entrance | Common | — | |
| `PJHS-ADMIN` | Principal / Office | Office | 3 | |
| `PJHS-COUNS` | Counseling | Office | 2 | |
| `PJHS-NURSE` | Nurse | Office | 1 | |
| `PJHS-101` | 7th Science | Classroom | 1 | 30 CBs |
| `PJHS-102` | 8th Science | Classroom | 1 | 30 CBs |
| `PJHS-103` | 7th Science (2) | Classroom | 1 | 30 CBs |
| `PJHS-104` | 8th Science (2) | Classroom | 1 | 30 CBs |
| `PJHS-105` | Art | Classroom | 1 | 30 CBs |
| `PJHS-106` | Music | Classroom | 1 | 30 CBs |
| `PJHS-107` | Family & Consumer Sci | Classroom | 1 | 30 CBs |
| `PJHS-108` | Technology / STEM | Classroom | 1 | 30 CBs |
| `PJHS-109` | Special Education | Classroom | 2 | |
| `PJHS-LIB` | Library | Library | 1 | 10 CBs |
| `PJHS-CAF` | Cafeteria | Common | 2 food service | |
| `PJHS-GYM` | Gymnasium | Gym | — | |
| `PJHS-IDF1` | Network Closet F1 | IDF | — | |

**Floor 2**

| Room Code | Name | Type | Staff | Notes |
|-----------|------|------|-------|-------|
| `PJHS-201` | 7th Math | Classroom | 1 | 30 CBs |
| `PJHS-202` | 7th Math (2) | Classroom | 1 | 30 CBs |
| `PJHS-203` | 8th Math | Classroom | 1 | 30 CBs |
| `PJHS-204` | 8th Math (2) | Classroom | 1 | 30 CBs |
| `PJHS-205` | 7th ELA | Classroom | 1 | 30 CBs |
| `PJHS-206` | 7th ELA (2) | Classroom | 1 | 30 CBs |
| `PJHS-207` | 8th ELA | Classroom | 1 | 30 CBs |
| `PJHS-208` | 8th ELA (2) | Classroom | 1 | 30 CBs |
| `PJHS-209` | Social Studies 7 | Classroom | 1 | 30 CBs |
| `PJHS-210` | Social Studies 8 | Classroom | 1 | 30 CBs |
| `PJHS-211` | Spanish | Classroom | 1 | 30 CBs |
| `PJHS-212` | ELL | Classroom | 1 | |
| `PJHS-IDF2` | Network Closet F2 | IDF | — | |

### PJHS Network Infrastructure

| Device | Location | Role |
|--------|----------|------|
| `PJHS-SW-01` | PJHS-IDF1 | Access switch F1 |
| `PJHS-SW-02` | PJHS-IDF2 | Access switch F2 |
| `PJHS-AP-01` | PJHS-LOBBY | Lobby |
| `PJHS-AP-02` | PJHS-LIB | Library |
| `PJHS-AP-03` | PJHS-CAF | Cafeteria |
| `PJHS-AP-04` | PJHS-101 corridor | Science wing |
| `PJHS-AP-05` | PJHS-201 corridor | Math/ELA wing |

---

## Site 5: Hansen Elementary (HES)

**Address:** 614 Clay St, Cedar Falls, IA 50613
**Building:** Single-story (1980s construction)
**Staff:** 42
**Students:** 480 (grades K–5, ~80 per grade, 2 classes per grade)
**Chromebooks:** 160 (shared carts — 1 cart per 2 classrooms)
**Staff laptops:** 42

### HES Rooms

| Room Code | Name | Type | Staff | Chromebook Cart |
|-----------|------|------|-------|----------------|
| `HES-LOBBY` | Main Entrance / Office | Common | 2 (secretary, principal) | — |
| `HES-ADMIN` | Principal Office | Office | 1 (Michelle Torres) | — |
| `HES-NURSE` | Nurse | Office | 1 | — |
| `HES-COUNS` | Counselor | Office | 1 | — |
| `HES-01` | Kindergarten A | Classroom | 1 + aide | Cart shared w/ HES-02 (20 CBs) |
| `HES-02` | Kindergarten B | Classroom | 1 + aide | Shared cart |
| `HES-03` | Grade 1 A | Classroom | 1 | Cart shared w/ HES-04 (20 CBs) |
| `HES-04` | Grade 1 B | Classroom | 1 | Shared cart |
| `HES-05` | Grade 2 A | Classroom | 1 | Cart shared w/ HES-06 (20 CBs) |
| `HES-06` | Grade 2 B | Classroom | 1 | Shared cart |
| `HES-07` | Grade 3 A | Classroom | 1 | Cart shared w/ HES-08 (20 CBs) |
| `HES-08` | Grade 3 B | Classroom | 1 | Shared cart |
| `HES-09` | Grade 4 A | Classroom | 1 | Cart shared w/ HES-10 (20 CBs) |
| `HES-10` | Grade 4 B | Classroom | 1 | Shared cart |
| `HES-11` | Grade 5 A | Classroom | 1 | Cart shared w/ HES-12 (20 CBs) |
| `HES-12` | Grade 5 B | Classroom | 1 | Shared cart |
| `HES-13` | Special Education | Classroom | 2 (teacher + aide) | — |
| `HES-14` | Title 1 / Reading Lab | Classroom | 1 | — |
| `HES-15` | Music | Classroom | 1 | — |
| `HES-16` | Art | Classroom | 1 | — |
| `HES-17` | PE / Movement | Gym | 1 | — |
| `HES-LIB` | Library / Media | Library | 1 | 20 CBs at stations |
| `HES-CAF` | Cafeteria / Multi-purpose | Common | 2 food service | — |
| `HES-IDF` | Network Closet | IDF | — | — |

### HES Network Infrastructure

| Device | Location | Role |
|--------|----------|------|
| `HES-SW-01` | HES-IDF | Access switch |
| `HES-AP-01` | HES-LOBBY | Office / entrance |
| `HES-AP-02` | HES-LIB | Library |
| `HES-AP-03` | HES-03/05 corridor | Grades 1–2 wing |

---

## Site 6: Lincoln Elementary (LES)

**Address:** 615 Lincoln Ave, Cedar Falls, IA 50613
**Building:** Single-story (1970s construction, partially renovated 2015)
**Staff:** 40
**Students:** 460 (grades K–5)
**Chromebooks:** 160 (shared carts)
**Staff laptops:** 40

### LES Rooms

| Room Code | Name | Type | Staff | Chromebook Cart |
|-----------|------|------|-------|----------------|
| `LES-LOBBY` | Entrance / Main Office | Common | 2 | — |
| `LES-ADMIN` | Principal Office | Office | 1 (James Park) | — |
| `LES-NURSE` | Nurse | Office | 1 | — |
| `LES-COUNS` | Counselor | Office | 1 | — |
| `LES-01` | Kindergarten A | Classroom | 1 + aide | Cart (20 CBs) |
| `LES-02` | Kindergarten B | Classroom | 1 + aide | Shared cart |
| `LES-03` | Grade 1 A | Classroom | 1 | Cart (20 CBs) |
| `LES-04` | Grade 1 B | Classroom | 1 | Shared cart |
| `LES-05` | Grade 2 A | Classroom | 1 | Cart (20 CBs) |
| `LES-06` | Grade 2 B | Classroom | 1 | Shared cart |
| `LES-07` | Grade 3 A | Classroom | 1 | Cart (20 CBs) |
| `LES-08` | Grade 3 B | Classroom | 1 | Shared cart |
| `LES-09` | Grade 4 A | Classroom | 1 | Cart (20 CBs) |
| `LES-10` | Grade 4 B | Classroom | 1 | Shared cart |
| `LES-11` | Grade 5 A | Classroom | 1 | Cart (20 CBs) |
| `LES-12` | Grade 5 B | Classroom | 1 | Shared cart |
| `LES-13` | Special Education | Classroom | 2 | — |
| `LES-14` | Title 1 | Classroom | 1 | — |
| `LES-15` | Music | Classroom | 1 | — |
| `LES-16` | Art | Classroom | 1 | — |
| `LES-LIB` | Library | Library | 1 | 20 CBs |
| `LES-CAF` | Cafeteria | Common | 2 food service | — |
| `LES-GYM` | Gymnasium | Gym | 1 PE teacher | — |
| `LES-IDF` | Network Closet | IDF | — | — |

### LES Network Infrastructure

| Device | Location | Role |
|--------|----------|------|
| `LES-SW-01` | LES-IDF | Access switch |
| `LES-AP-01` | LES-LOBBY | Office / entrance |
| `LES-AP-02` | LES-LIB | Library |
| `LES-AP-03` | LES-05/07 corridor | Grades 2–3 wing |

---

## Site 7: Orchard Hill Elementary (OHES)

**Address:** 1002 Orchard Dr, Cedar Falls, IA 50613
**Building:** Single-story (2005 construction — newest elementary)
**Staff:** 38
**Students:** 440 (grades K–5)
**Chromebooks:** 170 (slightly more — newer building, better cart storage)
**Staff laptops:** 38

### OHES Rooms

| Room Code | Name | Type | Staff | Chromebook Cart |
|-----------|------|------|-------|----------------|
| `OHES-LOBBY` | Entrance / Main Office | Common | 2 | — |
| `OHES-ADMIN` | Principal Office | Office | 1 (Karen Nguyen) | — |
| `OHES-NURSE` | Nurse | Office | 1 | — |
| `OHES-COUNS` | Counselor | Office | 1 | — |
| `OHES-01` | Kindergarten A | Classroom | 1 + aide | Cart (28 CBs — newer building has more storage) |
| `OHES-02` | Kindergarten B | Classroom | 1 + aide | Shared |
| `OHES-03` | Grade 1 A | Classroom | 1 | Cart (28 CBs) |
| `OHES-04` | Grade 1 B | Classroom | 1 | Shared |
| `OHES-05` | Grade 2 A | Classroom | 1 | Cart (28 CBs) |
| `OHES-06` | Grade 2 B | Classroom | 1 | Shared |
| `OHES-07` | Grade 3 A | Classroom | 1 | Cart (28 CBs) |
| `OHES-08` | Grade 3 B | Classroom | 1 | Shared |
| `OHES-09` | Grade 4 A | Classroom | 1 | Cart (28 CBs) |
| `OHES-10` | Grade 4 B | Classroom | 1 | Shared |
| `OHES-11` | Grade 5 A | Classroom | 1 | Cart (28 CBs) |
| `OHES-12` | Grade 5 B | Classroom | 1 | Shared |
| `OHES-13` | Special Education | Classroom | 2 | — |
| `OHES-14` | Title 1 | Classroom | 1 | — |
| `OHES-15` | Music | Classroom | 1 | — |
| `OHES-LIB` | Library / Media | Library | 1 | 22 CBs |
| `OHES-CAF` | Cafeteria | Common | 2 food service | — |
| `OHES-GYM` | Gymnasium | Gym | 1 PE teacher | — |
| `OHES-IDF` | Network Closet | IDF | — | — |

### OHES Network Infrastructure

| Device | Location | Role |
|--------|----------|------|
| `OHES-SW-01` | OHES-IDF | Access switch |
| `OHES-AP-01` | OHES-LOBBY | Office / entrance |
| `OHES-AP-02` | OHES-LIB | Library |
| `OHES-AP-03` | OHES-GYM | Gymnasium / cafeteria |

---

## District-Wide Totals

| Category | Count | Notes |
|----------|-------|-------|
| Buildings / sites | 7 | |
| Floors (total across all buildings) | 11 | DO×1, CFHS×2, CFMS×2, PJHS×2, HES×1, LES×1, OHES×1 |
| Named rooms | 178 | All rooms in all buildings |
| Classrooms | 118 | |
| Admin / office rooms | 28 | |
| Specialty rooms (gym, lib, caf, etc.) | 32 | |
| Network closets (IDF/MDF) | 13 | |
| Meraki switches | 15 | |
| Meraki APs | 32 | |
| Meraki MX (firewalls) | 2 | Both at DO |
| **Total Meraki devices** | **49** | |
| Servers | 8 | All at DO-SERVER-ROOM |
| Staff laptops (start of year) | 320 | Distributed per site |
| Chromebooks | 1,800 | Distributed per site |
| **Total managed devices** | **2,128** | At sim start |

---

## Hostname and Device ID Conventions

All hostnames and device IDs derive from this layout. The rules are:

### Staff Laptops
- **Hostname:** `{SITE}-LT-{NNN}` (e.g., `CFHS-LT-001`)
- **Intune Device ID:** `{SITE}-LT-{NNN}` (same as hostname)
- **Defender Device Name:** `{SITE}-LT-{NNN}`
- **AD Computer Name:** `{SITE}-LT-{NNN}`
- **FQDN:** `{site-lt-nnn}.cedarfalls.k12.ia.us`
- **IP:** Site staff subnet, sequential (e.g., `10.1.20.1` for `CFHS-LT-001`)
- **Assigned room:** Derived from teacher assignment (e.g., CFHS-LT-001 belongs to teacher in CFHS-101)

### Chromebooks
- **Hostname:** `{SITE}-CB-{NNNN}` (e.g., `CFHS-CB-0001`)
- **Chrome Management Asset ID:** `{SITE}-CB-{NNNN}`
- **Serial (simulated):** `CF{SITE}CB{NNNN}` (e.g., `CFCFHSCB0001`)
- **Assigned location:** Cart in classroom (e.g., CFHS-CB-0001 through CFHS-CB-0030 → CFHS-101 cart)
- **IP:** Site student subnet, sequential (e.g., `10.2.20.1` for `CFHS-CB-0001`)

### Servers
- **Hostname:** `{ROLE}{NN}.cedarfalls.k12.ia.us` (e.g., `dc01.cedarfalls.k12.ia.us`)
- **Location:** Always `DO-SERVER-ROOM`
- **IP:** Server VLAN 10.1.1.x (fixed, per district-architecture.md)

### Meraki Network Devices
- **Hostname:** `{SITE}-{TYPE}-{NN}` (e.g., `CFHS-AP-01`, `DO-SW-CORE-01`)
- **Management IP:** 10.4.0.x (sequential across all sites)
- **Location:** Specific room noted in network infrastructure tables above

### Printers (not in current scan set, future use)
- **Hostname:** `{SITE}-PR-{ROOM}-{N}` (e.g., `CFHS-PR-ADMIN-1`, `DO-PR-IT-1`)
- **IP:** Printer VLAN 10.5.0.x

---

## Staff Assignment Map

Staff laptops are assigned to specific rooms. This drives which site subnet they appear on and which room's teacher they represent in AD.

| Site | Device Range | Room Assignment Pattern |
|------|-------------|------------------------|
| CFHS | CFHS-LT-001 – CFHS-LT-095 | LT-001–010 → Science wing; LT-011–020 → Arts; LT-021–025 → Admin; LT-026–035 → Library/CAF/Support; LT-036–070 → Floor 2 classrooms; LT-071–078 → PE/Gym; LT-079–095 → Floating/SPED/ELL |
| CFMS | CFMS-LT-001 – CFMS-LT-065 | LT-001–010 → F1 classrooms; LT-011–020 → F2 Math; LT-021–032 → F2 ELA/SS; LT-033–038 → Admin/Support; LT-039–065 → remaining classrooms |
| PJHS | PJHS-LT-001 – PJHS-LT-055 | Similar distribution across F1/F2 classrooms |
| HES | HES-LT-001 – HES-LT-042 | LT-001–012 → grade classrooms K-5; LT-013–017 → specialty; LT-018–020 → admin; LT-021–042 → aides/support |
| LES | LES-LT-001 – LES-LT-040 | Same pattern as HES |
| OHES | OHES-LT-001 – OHES-LT-038 | Same pattern |
| DO | DO-LT-001 – DO-LT-045 | All in DO — admin, business, HR, curriculum, IT |
