# Black-Box Penetration Testing Report

## Mediroza General Hospital

| Assessment | Details |
|:--|:--|
| **Assessment Type** | External Black-Box Web Application Penetration Test |
| **Target** | `https://medirozahospital.com` |
| **Program** | Networkwalks Cybersecurity Internship — Batch B084, Week 4 |
| **Testing Environment** | Kali Linux, Firefox |
| **Overall Risk** | **Critical** |

---

## 01. Executive Summary

I conducted an authorised black-box assessment of the Mediroza General Hospital web application as part of the Networkwalks Cybersecurity Internship. Testing identified a SQL injection weakness in the patient portal login that enabled a full authentication bypass, an unauthenticated SQL database backup publicly accessible through a legacy directory, and weak password protection on three encrypted pathology reports retrieved through the bypass.

The assessment also confirmed directory listing on the legacy directory and a sensitive metadata disclosure in one of the recovered PDF reports. The exposed backup contained **30 staff records** and **10 shareholder records**. Metadata recovered from one report independently referenced the same legacy backup directory, corroborating the finding from a completely separate source.

### Findings Overview

| ID | Finding | Severity | CWE |
|:--|:--|:--|:--|
| **F-01** | SQL Injection — Patient Portal Authentication Bypass | **Critical** | CWE-89 |
| **F-02** | Unauthenticated Database Backup Disclosure | **High** | CWE-538 |
| **F-03** | Weak Password Protection on Patient PDFs | **High** | CWE-521 |
| **F-04** | Sensitive PDF Metadata Disclosure | **Medium** | CWE-200 |
| **F-05** | Directory Listing on Legacy Directory | **Low** | CWE-548 |

---

## 02. Scope & Methodology

**Scope:** The assigned Mediroza General Hospital web application and directly associated files and subdomains encountered during the Networkwalks-authorised assessment.

**Approach:** Reconnaissance → Scanning & Enumeration → Initial Access → PDF Password Security → PDF Metadata Analysis.

### Tools Used

| Tool | Purpose |
|:--|:--|
| **WHOIS, dig, crt.sh** | Domain intelligence and subdomain enumeration |
| **Subfinder, Gobuster, ffuf** | Subdomain and directory/content discovery |
| **Firefox** | Manual login testing, portal verification and evidence collection |
| **cURL** | HTTP header and response inspection where permitted |
| **pdf2john, John the Ripper, RockYou** | Offline hash extraction and dictionary password recovery |
| **qpdf** | Decryption of PDF files once passwords were recovered |
| **ExifTool** | Extraction of PDF document metadata |

### Limitations Encountered

Several endpoints (including the `heartpatient.medirozahospital.com` subdomain) were protected by a JavaScript-based anti-automation check that served a client-side "verification" page instead of real content to `curl`, Gobuster and WPScan. This caused several apparent `200 OK` results during automated directory brute-forcing to be false positives. Testing was switched to a standard Firefox session wherever this was encountered, and the subdomain itself turned out to be an unrelated practice page explicitly marked for packet-capture exercises, not part of the real application.

---

## 03. Technical Assessment

### Phase 1 — Reconnaissance

**Objective:** Identify domain information and publicly disclosed application paths.

```bash
whois medirozahospital.com
dig medirozahospital.com ANY
curl -s "https://crt.sh/?q=%.medirozahospital.com&output=json" | jq -r '.[].name_value' | sort -u
curl -s https://medirozahospital.com/robots.txt
```

**Results:** WHOIS identified **NameCheap** as the registrar. Certificate transparency logs revealed a subdomain, `heartpatient.medirozahospital.com`, which turned out to be an unrelated student practice page. The `robots.txt` file on the main domain listed `/patient/`, `/staff/` and `/old/` — paths excluded from search indexing but not protected from direct access.

### Phase 2 — Scanning & Enumeration

**Objective:** Inspect the disallowed paths disclosed by `robots.txt`.

#### F-05 — Directory Listing

```bash
curl -s https://medirozahospital.com/old/
```

**Result:** The `/old/` directory returned a browsable index listing `mediroza_db_backup_2019.sql`.

#### F-02 — Unauthenticated Database Backup Disclosure

**Result:** The backup was downloaded directly with no authentication required. It contained a `staff` table (**30 records**) and a `shareholders` table (**10 records**), including full names, emails, phone numbers, national ID numbers, exact monthly salaries, and shareholding percentages.

**Impact:** Public access to the backup disclosed sensitive organisational and financial records. Directory listing made the legacy file trivial to discover.

### Phase 3 — Initial Access & SQL Injection

**Objective:** Examine the patient portal's authentication handling.

#### F-01 — SQL Injection Authentication Bypass

**Login-bypass input used in the username field:**
```text
admin' --
```
with the password field left blank.

**Observed result:** The login attempt provided access to `/patient/portal.php` without a valid password. The portal displayed **"My lab reports"** with three downloadable, encrypted pathology reports belonging to patients S. Dlamini, P. Reddy and E. Thompson.

**Technical explanation:** A single quote in the submitted username likely terminates a string literal in a dynamically built SQL statement. When interpreted as SQL syntax, `--` turns the rest of the query into a comment, causing the password check to be skipped entirely. The server-side source was not available for inspection; this describes the most likely mechanism consistent with the observed black-box behaviour.

**Impact:** The authentication weakness permitted full, unauthenticated access to protected portal functionality and the three encrypted pathology reports.

### Phase 4 — PDF Password Security

**Objective:** Identify document encryption and evaluate password strength.

```bash
exiftool -FileName -PDFVersion -Encryption patient_report_{1,2,3}.pdf
```

**Result:** All three were PDF 1.4 files using **Standard V2.3 (128-bit)** encryption.

```bash
for f in patient_report_{1,2,3}.pdf; do
  perl /usr/share/john/pdf2john.pl "$f" > "${f%.pdf}.hash"
done
sed -i 's/\*4294967292\*/\*-4\*/' patient_report_{1,2,3}.hash
john --format=PDF --wordlist=/usr/share/wordlists/rockyou.txt patient_report_1.hash
john --show --format=PDF patient_report_1.hash
```

| Document | Encryption | Recovered password |
|:--|:--|:--|
| `patient_report_1.pdf` (S. Dlamini) | Standard V2.3 (128-bit) | `123456` |
| `patient_report_2.pdf` (P. Reddy) | Standard V2.3 (128-bit) | `password` |
| `patient_report_3.pdf` (E. Thompson) | Standard V2.3 (128-bit) | `!@#$%^&` |

```bash
qpdf --password='123456' --decrypt patient_report_1.pdf patient_report_1_decrypted.pdf
```

**Impact:** All three report passwords were recovered in under a minute of dictionary testing, negating the confidentiality provided by password-based encryption once the files were obtained.

### Phase 5 — PDF Metadata Analysis

#### F-04 — Sensitive PDF Metadata Disclosure

```bash
exiftool patient_report_3_decrypted.pdf
```

**Result:**
```
Author   : j.malik
Comments : DB backup moved to /old before site migration, do not delete
```

**Impact:** The `Author` field disclosed a valid internal username (`j.malik`), matching the IT Systems Administrator record found in the exposed `staff` table (F-02). The `Comments` field independently confirmed, from a completely separate source, the exact location of the exposed legacy backup directory exploited in F-02.

---

## 04. Findings & Remediation

| Finding | Recommended action |
|:--|:--|
| **F-01 — SQL Injection** | Replace string-built queries with parameterised statements, verify passwords separately and consistently, suppress database error details, and regression-test authentication. |
| **F-02 — Exposed Database Backup** | Remove SQL dumps from publicly served directories; restrict backup storage and review exposed deployment artifacts. |
| **F-03 — Weak PDF Passwords** | Enforce strong, unique document passwords, or move to authenticated, per-session document delivery instead of static passwords. |
| **F-04 — PDF Metadata** | Strip internal author identifiers, comments and unnecessary software metadata before distributing reports. |
| **F-05 — Directory Listing** | Disable directory indexing and restrict or remove legacy paths. |

**Remediation priority:** Fix authentication and remove the public backup first, followed by report security and information-disclosure weaknesses.

---

## 05. Conclusion

This assessment demonstrated how a single authentication weakness, combined with an exposed legacy directory and weak document protection, allowed an external, unauthenticated tester to retrieve confidential patient pathology reports along with complete staff salary and shareholder records. The highest-priority issues are the patient-portal authentication bypass and the publicly accessible SQL backup. Recommended fixes focus on secure query handling, proper file and access controls, strong document protection, and metadata sanitisation.

**Networkwalks Cybersecurity Internship — Batch B083**
