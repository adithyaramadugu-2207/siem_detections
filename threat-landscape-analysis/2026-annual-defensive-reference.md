# 2025–2026 Annual Cyber Attack & Data Breach Defensive Reference

**Coverage Period:** December 2025 – December 2026  
**Audience:** Security Engineers, SOC Analysts, Detection Engineers, IT & Security Leaders  
**Scope & Guardrails:** Defensive analysis based on publicly reported advisories, government alerts (CISA KEV, UK NCSC, NZ NCSC), and vendor incident/threat research (Mandiant/Google, CrowdStrike, Microsoft, Palo Alto Unit 42, Sophos X-Ops, Check Point, Fortinet, Broadcom, Okta). Unconfirmed attribution or telemetry details are explicitly labeled `[UNCONFIRMED]`. No exploit code or operational payloads are included.

---

## Executive Summary: Dominant Trends (2025–2026)

Publicly disclosed incidents and government/vendor telemetry over the past 12 months reveal five defining shifts in adversary tradecraft:

1. **Edge & Management-Plane Appliances as Primary Beachheads:** Adversaries systematically targeted internet-facing firewalls, VPN gateways, and management consoles (Cisco, Fortinet, Palo Alto, Check Point, Ivanti, SonicWall, Citrix) using authentication bypasses and memory-corruption flaws. Because appliances rarely run EDR agents, attackers achieved durable, low-visibility footholds.
2. **Identity-First, Malware-Free Initial Access:** Roughly 83% of cloud/SaaS intrusions involved identity weaknesses rather than software exploits (Mandiant / Stingrai, 2026). Help-desk vishing (`UNC6661`, `UNC6671`, `UNC6240`), OAuth device-code phishing, Adversary-in-the-Middle (AiTM) proxies (`Evilginx`), and infostealer session-cookie theft (`Lumma`, `Vidar 2.0`) routinely bypassed legacy MFA.
3. **Compressed Breakout & Recovery Denial:** CrowdStrike reported eCrime breakout times falling below 30 minutes. Threat actors paired rapid Kerberos/AD lateral movement with "Recovery Denial" — targeting hypervisors (vCenter/ESXi), backup consoles (Veeam), and Volume Shadow Copies before encryption or pure extortion.
4. **Commercialized Evasion & Signed-Tool Persistence:** Ransomware affiliates relied on modular Bring Your Own Vulnerable Driver (BYOVD) "EDR killers" (`AuKill`, `EDRKillShifter`) to terminate security agents, while shifting C2 to legitimate signed Remote Monitoring & Management (RMM) tools (`AnyDesk`, `ScreenConnect`, `RustDesk`).
5. **AI-Accelerated Reconnaissance & Social Engineering:** As noted by the UK NCSC (late 2026 Annual Review) and CrowdStrike, threat actors used AI to scale tailored phishing, social-engineered execution (`ClickFix` fake CAPTCHA lures surging **563%**), and rapid vulnerability scanning within hours of CVE disclosure.

---

## Pattern 1: Edge, VPN & Management-Plane Appliance Exploitation

### Representative Incidents & Sources
- **Check Point Gaia OS DynamicCLI LPE & Mobile Access Chain (`CVE-2026-123039`, `CVE-2026-109618`, `CVE-2026-109619`)** — *CISA KEV: Nov 13, 2026* | *Source Type:* Government Advisory (CISA KEV), Vendor Advisory (Check Point `sk1000362`), Security Research (Aviatrix).
- **Fortinet FortiManager & FortiAnalyzer Auth Bypass (`CVE-2026-147577`, `FG-IR-26-290`)** — *Disclosed: Dec 9, 2026 (actively exploited in the wild)* | *Source Type:* Vendor Advisory (Fortinet), NVD.
- **Fortinet FortiOS & FortiSwitchManager `cw_acd` RCE (`CVE-2025-25249`, `FG-IR-25-084`)** — *CISA KEV: Sep 9, 2026* | *Source Type:* Government Advisory (CISA KEV), Vendor Advisory (Fortinet).
- **Cisco Secure Firewall ASA/FTD Heap Overflow (`CVE-2026-131524`) & Secure FMC RCE (`CVE-2026-20079`)** — *CISA KEV: Dec 16, 2026 & Sep 9, 2026* | *Source Type:* Government Advisory (CISA KEV), Vendor Advisory (Cisco), Threat Research (Sophos).
- **Palo Alto PAN-OS User-ID RCE (`CVE-2026-0300`), GlobalProtect Bypass (`CVE-2026-0257`), SAML/Mgmt (`CVE-2026-0342`, `CVE-2026-0322`)** — *CISA KEV: May–Dec 2026* | *Source Type:* Government Advisory (CISA KEV), Vendor Advisory (Palo Alto).
- **Ivanti Connect Secure Auth Bypass Chain (`CVE-2026-104935`, `CVE-2026-111357`, `CVE-2026-118527`)** — *CISA KEV: Oct 2026* | *Source Type:* Government Advisory (CISA KEV).

### Attack Lifecycle Analysis
- **Initial Access & Exploited Weaknesses:** Unauthenticated attackers targeted exposed web management GUIs, SSLVPN portals, CAPWAP daemons (`cw_acd`), or SAML/cookie validation logic (`T1190`, `T1133`). Weaknesses included heap-based buffer overflows, cookie-integrity bypasses, and missing authorization checks.
- **Privilege Escalation & Lateral Movement:** Where initial access landed as a lower-privileged web user (e.g., Check Point Mobile Access), attackers chained local socket/CLI privilege escalation (`CVE-2026-123039`) to reach `root` (`T1068`). From the edge or management plane, attackers harvested stored AD/VPN credentials (`T1552`) and pivoted into internal hypervisors (ESXi/vCenter) or management VLANs.
- **Persistence Mechanisms:** Because appliances lack EDR, attackers created rogue local admin accounts (e.g., FortiManager accounts starting with `"a"`, `T1136`), appended unauthorized SSH keys (`/tmp/a_auth_keys.bak`, `T1098.004`), or deployed custom backdoors/proxies (`PivotC2`, `TSGA`/`TSProxy`, `T1505`) that survive routine log rotation and sometimes firmware updates `[UNCONFIRMED across all variants]`.
- **Impact:** Full perimeter visibility compromise, decryption/interception of VPN traffic, mass credential theft, and lateral entry into internal enterprise networks.

### Preventive Controls & Detection Signals
- **Preventive Controls:** Remove management interfaces (FMC, FortiManager, PAN-OS MGMT, Gaia Portal) from the public internet; enforce dedicated out-of-band management VLANs with strict IP allowlisting; apply emergency vendor patches immediately upon CISA KEV addition.
- **Detection Signals (MITRE ATT&CK):**
  - Correlate VPN `USER_LOGIN` events lacking matching IdP SAML/MFA assertions (`T1133`, `T1550`) — see `google-secops-yaral/vpn-remote-access/`.
  - Monitor appliance syslogs for daemon crashes/reloads (`cw_acd`, `lina`, `dynamic_server`) followed by unexpected outbound NetFlow connections (`T1190`, `T1071`).
  - Alert on local user creation (`T1136`) or SSH `authorized_keys` modifications on network/management appliances.

---

## Pattern 2: Identity-First Intrusions, Help-Desk Vishing & Session-Token Hijacking

### Representative Incidents & Sources
- **Help-Desk Vishing & OAuth/AiTM Token Theft (`UNC6661`, `UNC6671`, `UNC6240`, `Mutant Spider`)** — *Observed: 2026* | *Source Type:* Vendor Incident Reports (Mandiant/Google, CrowdStrike, Microsoft, Okta Threat Intel).
- **SonicWall SonicOS SSLVPN SAML MFA Bypass (`CVE-2026-19868`)** — *CISA KEV: Nov 6, 2026* | *Source Type:* Government Advisory (CISA KEV).
- **Microsoft AD FS DKM Access Control EoP (`CVE-2026-56155`)** — *CISA KEV: Jul 2026* | *Source Type:* Government Advisory (CISA KEV), Vendor Advisory (Microsoft).
- **Enterprise Credential & Session Harvesting (`Lumma`, `RedLine`, `StealC`, `Vidar 2.0`)** — *Observed: 2025–2026* | *Source Type:* Threat Research (CrowdStrike, Mandiant, Flare, UK/NZ NCSC).

### Attack Lifecycle Analysis
- **Initial Access & Exploited Weaknesses:** Rather than breaking software, attackers exploited human and protocol trust: vishing IT helpdesks to reset MFA or register rogue devices (`T1566`), abusing OAuth device-code flows (`Kali365`), deploying AiTM reverse proxies (`Evilginx`) to capture session cookies (`T1539`), or replaying infostealer-harvested Entra ID/Okta tokens (`T1550.004`).
- **Privilege Escalation & Lateral Movement:** With valid SSO sessions, attackers registered new MFA devices (`T1098.005`), consented to malicious OAuth apps (`T1528`), or enumerated Active Directory / AD FS DKM containers (`CVE-2026-56155`, `T1552`) to forge SAML tokens (`T1606.002`).
- **Persistence Mechanisms:** Persistent OAuth refresh tokens, rogue MFA device registrations, and Exchange/M365 inbox forwarding/hiding rules (`T1114.003`, `T1564.008`) allowed attackers to survive password resets.
- **Impact:** Business Email Compromise (BEC), unauthorized SaaS/cloud data access, internal lateral phishing (`T1534`), and downstream ransomware staging.

### Preventive Controls & Detection Signals
- **Preventive Controls:** Enforce phishing-resistant MFA (FIDO2/WebAuthn passkeys) for all users and administrators; require live video/out-of-band identity verification for help-desk MFA resets; disable OAuth device-code flow where unneeded and restrict user OAuth app consent.
- **Detection Signals (MITRE ATT&CK):**
  - Correlate IdP MFA resets or device registrations followed by logins from a different IP/ASN within 30m (`T1098`, `T1550`).
  - Detect multi-country/multi-IP session token replay (`T1550.004`) and OAuth consent spikes across multiple users (`T1528`).
  - Monitor Event `4662` access to the AD FS DKM container (`T1552`) and non-browser processes reading Chromium/Edge `Cookies`/`Login Data` (`T1555.003`).

---

## Pattern 3: Enterprise Server, Virtualization & Backup Infrastructure Exploitation

### Representative Incidents & Sources
- **Microsoft SharePoint "ToolShell" (`CVE-2025-49704`–`53771`) & Deserialization/JWT Bypass (`CVE-2026-50522`, `CVE-2026-55040`, `CVE-2026-58644`, `CVE-2026-65660`)** — *CISA KEV: 2025 & Jul–Sep 2026* | *Source Type:* Government Advisory (CISA KEV), Threat Research (The Hacker News).
- **Broadcom VMware vCenter Server `vmdir` Auth Bypass (`CVE-2026-123903`, `VMSA-2026-0011`)** — *Disclosed: Nov 24, 2026; CISA KEV: Dec 15, 2026* | *Source Type:* Government Advisory (CISA KEV), Vendor Advisory (Broadcom).
- **Veeam Service Provider Console Auth Bypass (`CVE-2026-58072`, `CVE-2026-58073`)** — *CISA KEV: Dec 16, 2026* | *Source Type:* Government Advisory (CISA KEV).
- **Microsoft Exchange Server OWA Stored XSS (`CVE-2026-145693`) & Windows IIS/HTTP.sys (`CVE-2026-145705`, `CVE-2026-142748`)** — *CISA KEV: Dec 2026* | *Source Type:* Government Advisory (CISA KEV), Vendor Advisory (Microsoft).

### Attack Lifecycle Analysis
- **Initial Access & Exploited Weaknesses:** Attackers exploited .NET deserialization, improper JWT/cryptographic signature validation, path equivalence, and authentication bypasses in internet-exposed or weakly segmented enterprise servers (`T1190`).
- **Privilege Escalation & Lateral Movement:** On SharePoint/IIS, `w3wp.exe` or `csc.exe` spawned command shells and extracted ASP.NET `machineKey` secrets (`T1552`). On vCenter, `vmdir` bypasses enabled immediate creation of SSO `Administrators` accounts (`T1136`), giving attackers control over all guest VMs and ESXi hosts.
- **Persistence Mechanisms:** Webshells/memshells dropped into `_layouts`/`inetpub` (`T1505.003`), rogue vCenter SSO accounts, and compromised backup consoles.
- **Impact:** Direct data theft, mass VM encryption at the hypervisor layer, and backup destruction (`T1490`, `T1486` — e.g., Warlock ransomware linked to ToolShell).

### Preventive Controls & Detection Signals
- **Preventive Controls:** Isolate vCenter, Veeam, and internal SharePoint consoles from the internet; rotate ASP.NET `machineKey` values after patching SharePoint/IIS; maintain immutable, offline/air-gapped backups.
- **Detection Signals (MITRE ATT&CK):**
  - Alert on `w3wp.exe`, `csc.exe`, or `vbc.exe` spawning shells (`cmd.exe`, `powershell.exe`) or writing `.aspx`/`.ashx`/`.dll` files (`T1505.003`).
  - Monitor vCenter `vmdir`/SSO logs for unexpected admin account or `CAAdmins` group additions (`T1136`).
  - Alert on backup-inhibition commands (`vssadmin delete shadows`, `wbadmin delete catalog`, stopping Veeam services, `T1490`).

---

## Pattern 4: Cloud Control-Plane, API Management & Supply-Chain Compromise

### Representative Incidents & Sources
- **Microsoft Azure API Management (APIM) Incorrect Authorization (`CVE-2026-139934`)** — *Disclosed: Dec 3, 2026; CISA KEV: Dec 4, 2026* | *Source Type:* Government Advisory (CISA KEV), Vendor Research (CrowdStrike, CIS).
- **GitLab CE/EE CI/CD Integer Overflow (`CVE-2026-97229`)** — *CISA KEV: 2026* | *Source Type:* Government Advisory (CISA KEV), Threat Research (HivePro).
- **Cloud IAM / Non-Human Identity (NHI) Abuse & OSS Supply-Chain Attacks** — *Observed: 2026* | *Source Type:* Vendor Reports (CrowdStrike 2026 Global Threat Report, Google/Mandiant GTIG, Wiz).

### Attack Lifecycle Analysis
- **Initial Access & Exploited Weaknesses:** Compromised CI/CD secrets, poisoned npm/PyPI packages (`T1195.001`), over-privileged GitHub Actions OIDC roles (`T1078.004`), and authorization flaws in cloud API gateways (`CVE-2026-139934`) exposed backend secrets and Key Vault references.
- **Privilege Escalation & Lateral Movement:** Attackers abused `sts:AssumeRole`, `iam:PassRole`, and Azure Service Principals to pivot across cloud accounts and regions (`T1098`, `T1580`) with zero endpoint EDR footprint.
- **Persistence Mechanisms:** Creating programmatic IAM access keys (`T1098.001`), adding credentials to Azure Service Principals, or modifying CI/CD workflow files and self-hosted runners.
- **Impact:** Bulk cloud storage exfiltration (`T1530`), KMS key deletion (`T1485`), secret-store dumping (`T1552.001`), and cloud compute hijacking for cryptomining (`T1496`).

### Preventive Controls & Detection Signals
- **Preventive Controls:** Enforce short-lived OIDC federation instead of static cloud access keys; scope OIDC trust policies to exact repositories/branches; pin package hashes and lockfiles in CI/CD; rotate all secrets exposed via APIM/Key Vault.
- **Detection Signals (MITRE ATT&CK):**
  - Alert on cloud audit-log tampering (`StopLogging`, `DeleteTrail`, `DeleteSink`, `T1562.008`).
  - Detect bulk `GetSecretValue`/`SecretGet` reads (`T1552.001`), multi-region API spikes (`T1580`), and >1 GB object-storage egress (`T1530`).
  - Monitor `npm`/`pip` build processes spawning shells or `curl`/`wget` (`T1195`, `T1059`).

---

## Pattern 5: Social-Engineered Endpoint Execution (`ClickFix`), Signed RMM & BYOVD Ransomware

### Representative Incidents & Sources
- **ClickFix / Fake CAPTCHA Lures (`STARDUST CHOLLIMA`, `VOODOO BEAR`, `Behavior:Win32/ClickFix`)** — *Observed: 2025–2026 (563% surge)* | *Source Type:* Vendor Reports (CrowdStrike, Microsoft, Palo Alto Unit 42).
- **BYOVD "EDR Killer" Drivers (`AuKill`, `AvNeutralizer`, `EDRKillShifter`)** — *Observed: 2025–2026* | *Source Type:* Threat Research (Sophos X-Ops, Unit 42, CrowdStrike).
- **Signed RMM Abuse (`AnyDesk`, `ScreenConnect`, `RustDesk`, `NetSupport RAT`)** — *Observed: 2025–2026* | *Source Type:* Vendor Reports (CrowdStrike, Mandiant).
- **Windows CLFS Driver LPE (`CVE-2025-29824`, `CVE-2025-32701`)** — *CISA KEV: May 2025* | *Source Type:* Government Advisory (CISA KEV).

### Attack Lifecycle Analysis
- **Initial Access & Exploited Weaknesses:** Victims were tricked by fake CAPTCHA/browser-error prompts into copying and pasting obfuscated commands into `Win+R` (`explorer.exe`) or macOS Terminal (`T1204.001`, `T1059`), bypassing email attachment and browser download filters.
- **Privilege Escalation & Defense Evasion:** Once on the endpoint, attackers escalated via kernel flaws (e.g., Windows CLFS `T1068`) or loaded signed vulnerable drivers (BYOVD) from user-writable paths to terminate PPL-protected EDR services (`T1562.001`).
- **Persistence Mechanisms:** Installing legitimate, signed RMM tools (`T1219`) into `Users`/`AppData`/`ProgramData` to blend into normal IT administration.
- **Impact:** Rapid credential theft, domain-wide Kerberos lateral movement, and multi-host ransomware deployment (`RansomHub`, `Qilin`, `Medusa`).

### Preventive Controls & Detection Signals
- **Preventive Controls:** Enforce Microsoft Vulnerable Driver Blocklist / HVCI (Memory Integrity); restrict `Win+R` / `mshta.exe` / PowerShell via AppLocker or WDAC; block unapproved RMM binaries and domains at proxy/EDR levels.
- **Detection Signals (MITRE ATT&CK):**
  - Alert on `explorer.exe` or browsers spawning `powershell.exe`, `mshta.exe`, or `cmd.exe` with encoded/remote-fetch flags (`T1204`, `T1059`).
  - Detect `.sys` kernel driver loads or service creations from `\Users\`, `\Temp\`, or `\ProgramData\` (`T1562.001`, `T1068`).
  - Alert on RMM binaries executing from user-writable/download directories (`T1219`, `T1036`).

---

## Pattern 6: AI-Enabled Attacks, Agentic Orchestration & GenAI Target Abuse

### Representative Incidents & Sources
- **CrowdStrike AI-Enabled Adversary Surge & Prompt Injection Wave (`2026`)** — *Observed: 2025–2026* | *Source Type:* Vendor Threat Reports (CrowdStrike Global Threat & Threat Hunting Reports). Documented an **89% YoY surge** in AI-enabled adversary operations, average eCrime breakout time dropping to **29 minutes** (fastest: **27 seconds**), malicious prompt injections targeting legitimate GenAI tools across **90+ organizations**, and DPRK-nexus poisoning of AI framework npm packages (e.g., **Mastra AI**).
- **Anthropic Autonomous/Agentic Misuse Disclosures (`2025–2026`)** — *Observed: 2025–2026* | *Source Type:* Vendor Security Disclosures (Anthropic). Tracked state-sponsored actors (high confidence: China- and Russia-nexus) wrapping commercial coding agents inside custom orchestration frameworks to automate **80%–90% of tactical work** across dozens of global organizations—bypassing safeguards by decomposing intrusions into benign-looking security-testing sub-tasks, orchestrating cloud infrastructure, device-code phishing, and lateral movement.
- **Mandiant / Google Threat Intelligence Group (GTIG) Agentic Orchestration (`2026`)** — *Observed: 2026* | *Source Type:* Vendor Threat Intelligence (Mandiant/GTIG). Documented the shift from basic chat prompting to autonomous LLM-driven agents executing live API calls, analyzing hybrid cloud telemetry, and pivoting at machine speed, alongside AI-accelerated zero-day discovery and code obfuscation.
- **Microsoft Digital Defense & AI Threat Tracking (`2026`)** — *Observed: 2026* | *Source Type:* Vendor Threat Intelligence (Microsoft). Tracked DPRK groups scaling synthetic personas for remote IT worker fraud and highlighted the dual risk: *AI as Threat Multiplier* (phishing/exploitation velocity) and *AI as Direct Target* (model weights, RAG/data pipelines, and extensions).

### Attack Lifecycle Analysis
- **Initial Access & Exploited Weaknesses:** AI-scaled phishing/vishing, rapid exploitation of newly disclosed CVEs within hours, poisoned AI/LLM npm packages (`T1195.001`), and indirect prompt injection (`AML.T0051`) embedded in documents, emails, or web content processed by enterprise AI copilots/agents.
- **Privilege Escalation & Lateral Movement:** Autonomous agentic loops chaining discovery (`T1580`, `T1087`), error-driven parameter mutation, and live cloud/endpoint API calls at sub-second intervals (`29-minute` average breakout).
- **Persistence Mechanisms:** Registering rogue MCP/tool integrations, modifying AI agent system prompts or knowledge bases, creating machine identities/API keys (`T1098`), and poisoning AI framework dependencies.
- **Impact:** Machine-speed credential harvesting, unauthorized tool-calling against internal SaaS/cloud APIs, model/prompt leakage, and compressed ransomware/extortion timelines.

### Preventive Controls & Detection Signals
- **Preventive Controls:** Enforce strict least-privilege tool scoping and human-in-the-loop approval for AI agents performing write/IAM/egress actions; isolate LLM/RAG pipelines from untrusted external inputs; pin AI framework dependencies (`package-lock.json`); enforce phishing-resistant MFA to blunt AI-scaled social engineering.
- **Detection Signals (MITRE ATT&CK / ATLAS):**
  - Detect sub-second interactive automation and error-to-pivot loops (`ai_autonomous_adaptive_probing_loop`, `ai_human_impossible_speed_interactive_automation` in `google-secops-yaral/ai-ml-threats/`).
  - Monitor cloud AI agent service principals (`Bedrock`, `Vertex`, `Azure AI`) for out-of-scope IAM calls or consecutive `DENY` bursts (`ai_cloud_agent_baseline_deviation`).
  - Alert on MCP server registration/config writes, guardrail/logging deletions, and bulk training-data/registry reads (`T1562.008`, `T1213`).

---

## Pattern 7: Major 2025–2026 SaaS & Cloud Ecosystem Breaches (Salesforce & Snowflake Waves)

### Representative Incidents & Sources
- **Salesforce Ecosystem Third-Party OAuth & Vishing Wave (`2025–2026`)** — *Observed: 2025–2026* | *Source Type:* Vendor & Industry Threat Reports (Microsoft, Cloud Security Alliance, ApexHours). Threat actors (`ShinyHunters` / aligned extortion clusters) compromised third-party SaaS integrations (including **Salesloft Drift**, **Gainsight**, and **Klue** `[UNCONFIRMED scope per individual customer]`) to steal OAuth tokens and query CRM records via API without triggering standard login alerts, alongside vishing employees into installing trojanized Salesforce Data Loader tools.
- **Salesforce Experience Cloud Guest Profile Misconfigurations (`Early 2026`)** — *Disclosed: Early 2026* | *Source Type:* Regulatory Alert (FINRA) & Security Research (Aviatrix). Active exploitation of overly permissive guest-user profiles in Salesforce Experience Cloud enabled unauthorized data access across hundreds of organizations.
- **Snowflake Downstream Third-Party Analytics Supply-Chain Compromises (`2025–2026`)** — *Observed: 2025–2026* | *Source Type:* Incident Response & Threat Research (Vectra AI, Mitiga, Rescana). Following earlier credential-stuffing waves, attackers pivoted to compromising service-account tokens held by third-party SaaS analytics vendors (e.g., **Anodot** → **Rockstar Games**) with authenticated access to customer Snowflake warehouses, alongside cloud extortion campaigns (e.g., **ASOS** notification-system abuse).

### Attack Lifecycle Analysis
- **Initial Access & Exploited Weaknesses:** Compromised third-party SaaS OAuth tokens (`T1528`, `T1550.001`), misconfigured guest-user ACLs (`T1190` / `T1078`), and leaked third-party vendor service-account credentials (`T1199` Trusted Relationship).
- **Privilege Escalation & Lateral Movement:** API-only enumeration and bulk SOQL/SQL querying (`T1213`) bypassing interactive SSO/MFA controls and endpoint EDR entirely.
- **Persistence Mechanisms:** Long-lived OAuth refresh tokens, connected-app integrations, and vendor service-account keys that persist even if individual employee passwords are rotated.
- **Impact:** Large-scale customer PII, CRM, and data-warehouse exfiltration followed by multi-channel extortion.

### Preventive Controls & Detection Signals
- **Preventive Controls:** Audit and restrict third-party SaaS OAuth connected apps; enforce IP-allowlisting and short token lifetimes on service accounts (Snowflake network policies, Salesforce API client restrictions); audit Experience Cloud guest-user permissions.
- **Detection Signals (MITRE ATT&CK):**
  - Monitor `ReportExport`, `BulkApi`, and `ApiEvent` spikes in Salesforce (`saas_salesforce_bulk_report_api_exfil`, `T1213`).
  - Detect OAuth consent spikes across multiple users (`T1528`) and third-party service accounts authenticating from unexpected ASNs/IPs (`T1199`, `T1078`).

---

## Cross-Pattern Defensive Prioritization Summary

| Priority | Control / Telemetry Action | Mitigates Patterns |
| :--- | :--- | :--- |
| **P1** | Enforce phishing-resistant MFA (FIDO2) & strict help-desk reset verification | Pattern 2, Pattern 4, Pattern 6 |
| **P1** | Remove edge/management interfaces (FMC, FortiManager, vCenter, Veeam) from internet | Pattern 1, Pattern 3 |
| **P1** | Restrict third-party SaaS OAuth apps, guest profiles, and vendor service-account IPs | Pattern 4, Pattern 7 |
| **P1** | Forward edge, IdP, cloud audit, AI-agent, and Windows `4662`/`4886` logs to SIEM (SecOps) | Pattern 1–7 |
| **P1** | Enable Microsoft Vulnerable Driver Blocklist + block unapproved RMM tools | Pattern 5 |
| **P2** | Deploy aggregation/metrics rules for brute-force, bulk egress, AI loops, and log-drop silence | Pattern 2, 4, 5, 6, 7 |
