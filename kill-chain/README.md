# Enterprise detection pack

[Repository index](../README.md) · [Full family inventory](../attack/families.csv) · [Tactic totals](../attack/tactics.csv)

The Cyber Kill Chain pack contains 64 families from the repository. The counts and blind spots below apply only to this pack.

**Scope.** Windows, Linux, macOS, Active Directory, Entra ID, Okta, Microsoft 365, AWS, Azure, GCP, Kubernetes, SQL Server and database audit, CyberArk, GitHub and CI, VMware vCenter, SAP, OpenAI, Bedrock, Vertex AI, email and endpoint protection, threat intelligence, DNS, VPNs, proxies, firewalls and WAFs. Assumed platforms are Google SecOps, CrowdStrike Falcon LogScale and SentinelOne legacy Deep Visibility. Inventory is inferred from the repository. No customer log availability is assumed.

**64 detection families** with 64 Sigma files, 64 YARA-L implementations and 19 paired Falcon and SentinelOne hunts. Each implementation covers the same family. Do not count translations or the input to a correlation as extra detections. [Analyst inventory](inventory.csv) · [ATT&CK coverage](pack-coverage.csv) · [Navigator layer](pack-navigator.json)

The [repository-wide matrix](coverage.csv) and [repository-wide Navigator layer](navigator.json) include the other native families. See the [audit methodology](../attack/README.md). The pack-only exports above retain their original scope.

## Deploy in this order

1. **Check the source first.** Use the field contract below and inspect a sample in the target tenant. Start with management events and process execution. Prioritize externally exposed services, denied sign-in bursts, privileged group changes and recovery interference. [M-Trends 2026](https://cloud.google.com/security/resources/m-trends-executive-edition) informs this priority. The rankings are not measurements of this environment.
2. **Choose one primary alert per behavior.** In SecOps import the YARA-L file with the matching ckc_ name and run historical tests. In Falcon run the CQL as an event search. In SentinelOne run the expression after the header in legacy Deep Visibility. For existing detections compare overlap first, especially audit changes, mailbox delegation, DNS, service creation, cloud inference and tunneling. Use endpoint results to enrich the SIEM incident or suppress duplicate cases on host, user and time.
3. **For another SIEM**, use the Sigma file and a conversion pipeline. The custom enterprise_udm log source means flattened UDM field paths, not raw vendor fields. Map the fields, enums, normalized verdicts and event timestamp before conversion. A file with two YAML documents uses [Sigma value_count](https://sigmahq.io/docs/meta/correlations.html). Load both together and alert only on the correlation. If the backend lacks distinct-count support implement the stated threshold natively. Do not enable the input selection by itself.
4. **Replay and tune.** Run the included offline checks first. Then test a sanitized known event and its nearest negative on each vendor platform. For N distinct values test N−1, N, duplicate IDs, split groups and an event outside the window. Reject empty grouping keys. Require one record per source event and scope to one organization. Use event time. SecOps uses a 30-minute suppression window per match key. Sigma backends may use fixed versus sliding windows. Single matches keyed on event ID intentionally retain individual findings.
5. **Pilot in monitor mode.** Review at least a representative business cycle including patching, backups and deployment jobs. Record owner, expected daily volume and expiry for exceptions. Promote only after confirming alert context and ingestion health. Roll back by disabling the named rule or scheduled search, retaining investigation records. No content here automatically blocks activity.

## Field contract and dependencies

- [UDM field reference](https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list). Preserve event IDs, resolved user IDs, grouping fields and event time. Use scalar fields or equivalent per-record expansion with distinct IDs. YARA-L and Sigma use the same selection. Read the actual raw operation before treating a request as successful. Direct means the event records the named act or attempt. Partial means a proxy or incomplete evidence. Neither establishes malicious intent.
- **Enrichment required.** Names such as brand_new_lookalike_registration, brand_lure_malware_hosted, credential_phishing_url, browser_exploit_landing, production_release_invalid_provenance, client_exploit_prevented, anonymizer_source, external_forward_recipient and sensitive_upload_personal_storage are local classification labels, not vendor defaults or IOCs. Map a positive finding with the stated meaning to security_result.rule_name. Preserve final disposition on the same transaction. Do not assign a verdict from URL text alone. No supported signal means leave that rule disabled.
- **Normalization required.** The [Windows event parser](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/winevtlog) may require mapping specific event properties into the description, group, user or destination named in each rule. Enable the relevant audit policies and SACLs. Normalize Entra state changes, Exchange external forwarding, [GitHub](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/github) repository name and Kubernetes verb, URI, stage and roleRef from an audit policy that actually captures the body. Never retain secret request bodies just to populate these fields.
- **Cloud.** Confirm [AWS](https://docs.cloud.google.com/chronicle/docs/reference/aws-cloudtrail-field-map) eventSource and eventName, [Azure](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/azure-activity) operation name, [Google Cloud](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/gcp-cloudaudit) methodName and [Microsoft 365](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/office-365) Operation. Check root ARN representation, single-record snapshot IDs, Data Access and runtime audit coverage. OpenAI session attribution may omit API actors.
- **Network.** Normalize original client IP, NAT location, east-west labels, decoded URI, protocol and AAA command text. TLS inspection or application logs are necessary for URL and response verdicts. Do not log API tokens. Never infer a payload from port alone. Endpoint process rules need full paths, trustworthy parent names and arguments. The CQL and YARA-L argument patterns assume the shown order. S1 matches substrings in any order and may return extra candidates. No EDR clone is supplied for cloud, network, Windows security audit or centralized verdict logic.
- **Offline checks.** Install PyYAML and pySigma 2.5.0 in an isolated Python environment, then run python verify.py from this directory. Tests validate format, links, counts and representative predicates. Vendor compilation, source availability and detection precision still require tenant testing.

## Reading the map

The [Cyber Kill Chain](https://lockheedmartin.com/en-us/capabilities/cyber/cyber-kill-chain.html) orders milestones. [MITRE Enterprise ATT&CK v20.1](https://github.com/mitre-attack/attack-stix-data/tree/master/enterprise-attack) classifies goals and methods. Each rule has a primary milestone and lists all official tactics for its technique, including alternate uses. Tactic membership is not proof that all those goals occurred. The current catalog distinguishes TA0005 Stealth from TA0112 Defense Impairment. Attackers can repeat or skip stages.

| Stage | Primary and supporting tactics for these rules | Direct | Partial | EDR pairs |
|---|---|---:|---:|---:|
| 1. Reconnaissance | TA0043 Reconnaissance | 0 | 3 | 0 |
| 2. Weaponization | TA0042 Resource Development | 0 | 2 | 0 |
| 3. Delivery | TA0001 Initial Access | 0 | 4 | 0 |
| 4. Exploitation | TA0001 Initial Access, TA0002 Execution, TA0003 Persistence, TA0004 Privilege Escalation, TA0005 Stealth, TA0006 Credential Access | 9 | 4 | 6 |
| 5. Installation | TA0002 Execution, TA0003 Persistence, TA0004 Privilege Escalation, TA0006 Credential Access, TA0112 Defense Impairment | 16 | 2 | 6 |
| 6. Command and control | TA0011 Command and Control | 4 | 3 | 4 |
| 7. Actions on objectives | TA0005 Stealth, TA0006 Credential Access, TA0007 Discovery, TA0008 Lateral Movement, TA0009 Collection, TA0010 Exfiltration, TA0040 Impact | 5 | 12 | 3 |

## 1. Reconnaissance

Pre-access scanning maps to Reconnaissance. Internal fan-out after access is Discovery in stage 7. External vantage and client attribution determine the difference.

### Edge firewall

**Inbound RDP traffic is blocked across 20 addresses on one port** · Partial · [Sigma](01-reconnaissance/edge-firewall/ckc_blocked_ip_sweep.yml) · [YARA-L](../google-secops-yaral/network-firewall/ckc_blocked_ip_sweep.yaral)

- [T1595 Active Scanning → T1595.001 Scanning IP Blocks](https://attack.mitre.org/techniques/T1595/001/) · TA0043 Reconnaissance
- **Medium** — A horizontal scan exposes targeting but the firewall denied access.
- **Source** — Per-flow perimeter firewall logs before destination NAT. 20 distinct target.ip values per principal.ip, target.port in 5m.
- **False positives** — Provider health probes and internet measurement. **Tune** — Restrict to owned public addresses and verified external sources.

### Public WAF

**Scanner user agent requests ten distinct web resources** · Partial · [Sigma](01-reconnaissance/public-waf/ckc_vulnerability_probe.yml) · [YARA-L](../google-secops-yaral/waf-load-balancer/ckc_vulnerability_probe.yaral)

- [T1595 Active Scanning → T1595.002 Vulnerability Scanning](https://attack.mitre.org/techniques/T1595/002/) · TA0043 Reconnaissance
- **Medium** — A named scanner is useful evidence of intent but headers are spoofable.
- **Source** — Public reverse proxy or WAF access logs with user agents. 10 distinct target.url values per principal.ip, target.hostname in 5m.
- **False positives** — Approved vulnerability assessment. **Tune** — Exclude scheduled scanner identities and verify decoded paths.

**One client hits 25 distinct missing administrative paths** · Partial · [Sigma](01-reconnaissance/public-waf/ckc_web_path_sweep.yml) · [YARA-L](../google-secops-yaral/waf-load-balancer/ckc_web_path_sweep.yaral)

- [T1595 Active Scanning → T1595.003 Wordlist Scanning](https://attack.mitre.org/techniques/T1595/003/) · TA0043 Reconnaissance
- **Medium** — Broad failed probing often precedes exploitation but may be research.
- **Source** — Internet-facing WAF HTTP requests with real client IP and status. 25 distinct target.url values per principal.ip, target.hostname in 5m.
- **False positives** — Authorized external scanning. **Tune** — Restore original client IP and exclude scanner ranges and repeated query strings.

## 2. Weaponization

Resource Development is the closest fit. Both signals require external monitoring and show preparation, not creation of a payload. Without those feeds leave this stage blind. CI provenance failures are placed at delivery because the observable event is distribution.

### Threat intelligence

**Brand monitoring reports a newly registered impersonation domain** · Partial · [Sigma](02-weaponization/threat-intelligence/ckc_lookalike_domain.yml) · [YARA-L](../google-secops-yaral/threat-intel/ckc_lookalike_domain.yaral)

- [T1583 Acquire Infrastructure → T1583.001 Domains](https://attack.mitre.org/techniques/T1583/001/) · TA0042 Resource Development
- **Medium** — External staging warrants investigation but registration does not prove targeting.
- **Source** — Brand monitoring feed normalized with a confirmed new lookalike registration verdict and observed domain. One matching event.
- **False positives** — Defensive registrations by brand counsel. **Tune** — Exclude controlled domains and require verified registration time and similarity.

**External monitoring confirms a malicious payload staged on a brand lure** · Partial · [Sigma](02-weaponization/threat-intelligence/ckc_staged_payload.yml) · [YARA-L](../google-secops-yaral/threat-intel/ckc_staged_payload.yaral)

- [T1608 Stage Capabilities → T1608.001 Upload Malware](https://attack.mitre.org/techniques/T1608/001/) · TA0042 Resource Development
- **High** — A functioning hosted payload creates a near-term delivery risk.
- **Source** — Digital risk feed with sandbox confirmation and a staging host. One matching event.
- **False positives** — Research sinkholes and approved simulation sites. **Tune** — Require a current payload verdict and validate ownership before blocking.

## 3. Delivery

Initial Access covers contact with a victim, including phishing and compromised releases. An allowed email or web response does not demonstrate execution. A payload transfer after foothold belongs to stage 6.

### Email gateway

**Mail gateway permits an executable disguised with a document extension** · Partial · [Sigma](03-delivery/email-gateway/ckc_delivered_archive_lure.yml) · [YARA-L](../google-secops-yaral/email-security/ckc_delivered_archive_lure.yaral)

- [T1566 Phishing → T1566.001 Spearphishing Attachment](https://attack.mitre.org/techniques/T1566/001/) · TA0001 Initial Access
- **High** — A recipient can execute the disguised attachment.
- **Source** — Inbound mail gateway delivery records with attachment path and final disposition. One matching event.
- **False positives** — Internal training mail and old software distribution. **Tune** — Scope to external senders and allow known simulation message IDs.

### GitHub and CI

**A production deployment admits an artifact whose provenance check failed** · Partial · [Sigma](03-delivery/github-and-ci/ckc_unsigned_release.yml) · [YARA-L](../google-secops-yaral/source-control/ckc_unsigned_release.yaral)

- [T1195 Supply Chain Compromise → T1195.002 Compromise Software Supply Chain](https://attack.mitre.org/techniques/T1195/002/) · TA0001 Initial Access
- **High** — A failed supply chain control permits delivery to downstream environments.
- **Source** — CI admission decision joined to GitHub release metadata and repository name. One matching event.
- **False positives** — Emergency builds and signing key rotation. **Tune** — Require production scope in the mapped policy and match reviewed emergency releases.

### Microsoft 365

**Exchange delivers a message with a positive credential phishing URL finding** · Partial · [Sigma](03-delivery/microsoft-365/ckc_delivered_credential_link.yml) · [YARA-L](../google-secops-yaral/email-security/ckc_delivered_credential_link.yaral)

- [T1566 Phishing → T1566.002 Spearphishing Link](https://attack.mitre.org/techniques/T1566/002/) · TA0001 Initial Access
- **High** — A known credential lure reached a mailbox.
- **Source** — Exchange Online mail events enriched with post-delivery URL verdict. One matching event.
- **False positives** — Authorized phishing drills. **Tune** — Suppress by campaign ID and recheck quarantine or purge status.

### Web proxy

**A proxy permits a response classified as a browser exploit landing page** · Partial · [Sigma](03-delivery/web-proxy/ckc_drive_by_verdict.yml) · [YARA-L](../google-secops-yaral/web-proxy/ckc_drive_by_verdict.yaral)

- [T1189 Drive-by Compromise](https://attack.mitre.org/techniques/T1189/) · TA0001 Initial Access
- **High** — The response reached the browser but endpoint execution remains unknown.
- **Source** — Secure web gateway response verdict and transaction disposition. One matching event.
- **False positives** — Security testing and sandbox egress. **Tune** — Separate analyst browsing and verify final response was not replaced.

## 4. Exploitation

Use Initial Access when a service or account admits the adversary, and Execution for the first interpreter or administrative API call. A spray is Credential Access before entry. Valid logins and scripted execution can bypass software exploitation entirely.

### AWS

**CloudTrail records successful root console access** · Direct · [Sigma](04-exploitation/aws/ckc_root_access.yml) · [YARA-L](../google-secops-yaral/cloud-infrastructure/ckc_root_access.yaral)

- [T1078 Valid Accounts → T1078.004 Cloud Accounts](https://attack.mitre.org/techniques/T1078/004/) · TA0005 Stealth, TA0003 Persistence, TA0004 Privilege Escalation, TA0001 Initial Access
- **High** — Root access bypasses ordinary delegated role boundaries.
- **Source** — AWS CloudTrail sign-in records with root ARN and ALLOW result. One matching event.
- **False positives** — Emergency account recovery. **Tune** — Require a corresponding approved incident and review root MFA.

### Azure

**Azure requests execution through VM Run Command** · Direct · [Sigma](04-exploitation/azure/ckc_vm_run_command.yml) · [YARA-L](../google-secops-yaral/cloud-infrastructure/ckc_vm_run_command.yaral)

- [T1651 Cloud Administration Command](https://attack.mitre.org/techniques/T1651/) · TA0002 Execution
- **High** — Control-plane execution can bypass interactive host access.
- **Source** — Azure Activity operation names for Compute virtual machines. One matching event.
- **False positives** — Fleet repair scripts and inventory jobs. **Tune** — Restrict by subscription and allow tightly scoped automation principals.

### Endpoint protection

**Endpoint prevention reports a blocked client exploit** · Partial · [Sigma](04-exploitation/endpoint-protection/ckc_exploit_prevention.yml) · [YARA-L](../google-secops-yaral/endpoint-alerts/ckc_exploit_prevention.yaral)

- [T1203 Exploitation for Client Execution](https://attack.mitre.org/techniques/T1203/) · TA0002 Execution
- **High** — Blocking reduces immediate impact but nearby attempts may have succeeded.
- **Source** — Central endpoint exploit prevention verdict with victim hostname. One matching event.
- **False positives** — Application compatibility faults in browsers or office software. **Tune** — Validate vendor prevention disposition and group by application version.

### Entra ID and Okta

**One IP generates rejected logins for 15 different users** · Partial · [Sigma](04-exploitation/entra-id-and-okta/ckc_idp_spray.yml) · [YARA-L](../google-secops-yaral/identity-saas/ckc_idp_spray.yaral)

- [T1110 Brute Force → T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/) · TA0006 Credential Access
- **High** — Multiple targeted accounts increase compromise likelihood even without known success.
- **Source** — Entra or Okta sign-in audit with failed target accounts. 15 distinct target.user.userid values per principal.ip in 10m.
- **False positives** — Shared NAT addresses and broken enterprise SSO clients. **Tune** — Filter invalid-password failures upstream and separate proxy pools.

### Kubernetes

**Kubernetes API receives an interactive shell exec request** · Direct · [Sigma](04-exploitation/kubernetes/ckc_exec_shell.yml) · [YARA-L](../google-secops-yaral/containers-kubernetes/ckc_exec_shell.yaral)

- [T1609 Container Administration Command](https://attack.mitre.org/techniques/T1609/) · TA0002 Execution
- **High** — Direct workload shell access enables changes outside the delivery pipeline.
- **Source** — Kubernetes API audit request URI including command parameters. One matching event.
- **False positives** — On-call troubleshooting. **Tune** — Scope by namespace and link to approved support sessions.

### Linux

**A web worker launches a shell that references a remote download** · Direct · [Sigma](04-exploitation/linux/ckc_web_shell_fetch.yml) · [YARA-L](../google-secops-yaral/linux-macos/ckc_web_shell_fetch.yaral) · [CQL](../crowdstrike-cql/linux-macos/ckc_web_shell_fetch.cql) · [S1QL](../sentinelone-dv/linux-macos/ckc_web_shell_fetch.s1ql)

- [T1059 Command and Scripting Interpreter → T1059.004 Unix Shell](https://attack.mitre.org/techniques/T1059/004/) · TA0002 Execution
- **High** — An internet service spawning a download shell suggests server-side execution.
- **Source** — Linux process creation with full image, command line and parent image. One matching event.
- **False positives** — Application build hooks and approved health checks. **Tune** — Allow reviewed service paths and job schedules only.

### Public WAF

**WAF permits an injection pattern on an externally served application** · Partial · [Sigma](04-exploitation/public-waf/ckc_allowed_injection.yml) · [YARA-L](../google-secops-yaral/waf-load-balancer/ckc_allowed_injection.yaral)

- [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) · TA0001 Initial Access
- **High** — A reachable request bypassed filtering but a 200 does not prove compromise.
- **Source** — WAF transactions with decoded URI and upstream response status. One matching event.
- **False positives** — Security validation and query demo applications. **Tune** — Exclude approved assessments and inspect server traces for execution.

### SAP on Windows

**SAP starts a command interpreter referencing PowerShell** · Direct · [Sigma](04-exploitation/sap-on-windows/ckc_sap_shell.yml) · [YARA-L](../google-secops-yaral/windows-endpoint/ckc_sap_shell.yaral) · [CQL](../crowdstrike-cql/windows-endpoint/ckc_sap_shell.cql) · [S1QL](../sentinelone-dv/windows-endpoint/ckc_sap_shell.s1ql)

- [T1059 Command and Scripting Interpreter → T1059.003 Windows Command Shell](https://attack.mitre.org/techniques/T1059/003/) · TA0002 Execution
- **High** — Chained interpreters under the service account can reach business data.
- **Source** — SAP on Windows process creation with full image, command line and parent image. One matching event.
- **False positives** — Approved application support wrappers. **Tune** — Review signed support utilities and expected SAP instance baselines.

### SQL Server

**SQL Server starts PowerShell with an encoded command option** · Direct · [Sigma](04-exploitation/sql-server/ckc_sql_encoded_ps.yml) · [YARA-L](../google-secops-yaral/windows-endpoint/ckc_sql_encoded_ps.yaral) · [CQL](../crowdstrike-cql/windows-endpoint/ckc_sql_encoded_ps.cql) · [S1QL](../sentinelone-dv/windows-endpoint/ckc_sql_encoded_ps.s1ql)

- [T1059 Command and Scripting Interpreter → T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/) · TA0002 Execution
- **High** — Execution under a database service identity creates a high-impact pivot.
- **Source** — SQL Server process creation with full image, command line and parent image. One matching event.
- **False positives** — Database maintenance automation. **Tune** — Verify SQL Agent ownership and approved job definitions.

### VPN appliances

**VPN appliance accepts a session flagged by its authentication risk engine** · Partial · [Sigma](04-exploitation/vpn-appliances/ckc_vpn_anonymous_login.yml) · [YARA-L](../google-secops-yaral/vpn-remote-access/ckc_vpn_anonymous_login.yaral)

- [T1133 External Remote Services](https://attack.mitre.org/techniques/T1133/) · TA0003 Persistence, TA0001 Initial Access
- **High** — Remote access was granted from an unusual network.
- **Source** — GlobalProtect, FortiGate or NetScaler VPN decision with anonymizer finding. One matching event.
- **False positives** — Travelers using legitimate privacy relays. **Tune** — Exclude sanctioned relays after confirming device assurance and MFA.

### Windows

**MSHTA launches with an HTTPS argument** · Direct · [Sigma](04-exploitation/windows/ckc_mshta_remote.yml) · [YARA-L](../google-secops-yaral/windows-endpoint/ckc_mshta_remote.yaral) · [CQL](../crowdstrike-cql/windows-endpoint/ckc_mshta_remote.cql) · [S1QL](../sentinelone-dv/windows-endpoint/ckc_mshta_remote.s1ql)

- [T1218 System Binary Proxy Execution → T1218.005 Mshta](https://attack.mitre.org/techniques/T1218/005/) · TA0005 Stealth
- **High** — A signed system utility can proxy execution of remote script content.
- **Source** — Windows process creation with full image, command line. One matching event.
- **False positives** — Legacy intranet help applications. **Tune** — Allow verified internal application paths and trusted parents.

**Word launches PowerShell with an encoded command option** · Direct · [Sigma](04-exploitation/windows/ckc_word_encoded_ps.yml) · [YARA-L](../google-secops-yaral/windows-endpoint/ckc_word_encoded_ps.yaral) · [CQL](../crowdstrike-cql/windows-endpoint/ckc_word_encoded_ps.cql) · [S1QL](../sentinelone-dv/windows-endpoint/ckc_word_encoded_ps.s1ql)

- [T1059 Command and Scripting Interpreter → T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/) · TA0002 Execution
- **High** — Script execution from a document with obfuscated input is unusual.
- **Source** — Windows process creation with full image, command line and parent image. One matching event.
- **False positives** — Signed document automation. **Tune** — Verify the parent signer and exclude only approved document workflows.

### macOS

**AppleScript runs a shell expression referencing a download utility** · Direct · [Sigma](04-exploitation/macos/ckc_apple_script_shell.yml) · [YARA-L](../google-secops-yaral/linux-macos/ckc_apple_script_shell.yaral) · [CQL](../crowdstrike-cql/linux-macos/ckc_apple_script_shell.cql) · [S1QL](../sentinelone-dv/linux-macos/ckc_apple_script_shell.s1ql)

- [T1059 Command and Scripting Interpreter → T1059.002 AppleScript](https://attack.mitre.org/techniques/T1059/002/) · TA0002 Execution
- **High** — Scripted downloads bypass normal browser controls.
- **Source** — macOS process creation with full image, command line. One matching event.
- **False positives** — Managed software installers. **Tune** — Check signed deployment agents and management windows.

## 5. Installation

Persistence includes account grants, services and configuration changes. Privilege Escalation often shares these mechanisms. Defense Impairment helps maintain access. Log removal can also take place after impact. Confirm the resulting state, not just the request.

### AWS

**An IAM caller creates console credentials for an existing user** · Direct · [Sigma](05-installation/aws/ckc_login_profile.yml) · [YARA-L](../google-secops-yaral/cloud-infrastructure/ckc_login_profile.yaral)

- [T1098 Account Manipulation → T1098.001 Additional Cloud Credentials](https://attack.mitre.org/techniques/T1098/001/) · TA0003 Persistence, TA0004 Privilege Escalation
- **High** — A new authentication path permits durable interactive access.
- **Source** — AWS CloudTrail IAM management events. One matching event.
- **False positives** — Initial user provisioning. **Tune** — Correlate with the IAM lifecycle request and flag old API-only identities.

**A caller requests that CloudTrail logging stop** · Direct · [Sigma](05-installation/aws/ckc_stop_trail.yml) · [YARA-L](../google-secops-yaral/cloud-infrastructure/ckc_stop_trail.yaral)

- [T1685 Disable or Modify Tools → T1685.002 Disable or Modify Cloud Log](https://attack.mitre.org/techniques/T1685/002/) · TA0112 Defense Impairment
- **High** — Loss of audit continuity can hide persistence and follow-on actions.
- **Source** — Organization CloudTrail management events forwarded separately. One matching event.
- **False positives** — Trail migration and decommissioning. **Tune** — Validate replacement trail health before excluding a maintenance event.

### Active Directory

**Windows logs a member addition to a privileged domain group** · Direct · [Sigma](05-installation/active-directory/ckc_privileged_group_add.yml) · [YARA-L](../google-secops-yaral/identity-saas/ckc_privileged_group_add.yaral)

- [T1098 Account Manipulation → T1098.007 Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/) · TA0003 Persistence, TA0004 Privilege Escalation
- **High** — Membership can establish durable administrative control.
- **Source** — Domain controller security group management events with resolved target group. One matching event.
- **False positives** — Help desk elevation and approved just-in-time access. **Tune** — Scope by group SID where localized and verify the membership expires.

### Azure

**Azure deletes a diagnostic setting** · Direct · [Sigma](05-installation/azure/ckc_diagnostics_delete.yml) · [YARA-L](../google-secops-yaral/cloud-infrastructure/ckc_diagnostics_delete.yaral)

- [T1685 Disable or Modify Tools → T1685.002 Disable or Modify Cloud Log](https://attack.mitre.org/techniques/T1685/002/) · TA0112 Defense Impairment
- **High** — Audit export may stop before downstream controls can respond.
- **Source** — Azure Activity administrative operations. One matching event.
- **False positives** — IaC redeployment. **Tune** — Verify diagnostics return on the same resource within the change window.

### Entra ID

**An Entra policy update includes a new disabled state** · Direct · [Sigma](05-installation/entra-id/ckc_disable_conditional_access.yml) · [YARA-L](../google-secops-yaral/identity-saas/ckc_disable_conditional_access.yaral)

- [T1556 Modify Authentication Process → T1556.009 Conditional Access Policies](https://attack.mitre.org/techniques/T1556/009/) · TA0112 Defense Impairment, TA0003 Persistence, TA0006 Credential Access
- **High** — Disabling sign-in restrictions can expose a protected identity population.
- **Source** — Entra audit with changed properties normalized to newState in description. One matching event.
- **False positives** — Controlled replacement of a conditional access policy. **Tune** — Verify a replacement is enforcing the same population and controls.

**An identity administrator assigns a privileged Entra role** · Direct · [Sigma](05-installation/entra-id/ckc_role_assignment.yml) · [YARA-L](../google-secops-yaral/identity-saas/ckc_role_assignment.yaral)

- [T1098 Account Manipulation → T1098.003 Additional Cloud Roles](https://attack.mitre.org/techniques/T1098/003/) · TA0003 Persistence, TA0004 Privilege Escalation
- **High** — Administrative grants can persist after the original login ends.
- **Source** — Entra directory audit operation with target role in object name. One matching event.
- **False positives** — Privileged identity management activations. **Tune** — Allow time-bound approved activations and verify role object mapping.

### GCP

**IAM creates or imports a service account key** · Direct · [Sigma](05-installation/gcp/ckc_service_account_key.yml) · [YARA-L](../google-secops-yaral/cloud-infrastructure/ckc_service_account_key.yaral)

- [T1098 Account Manipulation → T1098.001 Additional Cloud Credentials](https://attack.mitre.org/techniques/T1098/001/) · TA0003 Persistence, TA0004 Privilege Escalation
- **High** — Long-lived service credentials can escape short-lived identity controls.
- **Source** — GCP Admin Activity method names. One matching event.
- **False positives** — Planned credential rotation. **Tune** — Allow specific rotation accounts and verify previous key revocation.

### Kubernetes

**Audit shows a newly created cluster binding to cluster-admin** · Direct · [Sigma](05-installation/kubernetes/ckc_cluster_admin_binding.yml) · [YARA-L](../google-secops-yaral/containers-kubernetes/ckc_cluster_admin_binding.yaral)

- [T1098 Account Manipulation → T1098.006 Additional Container Cluster Roles](https://attack.mitre.org/techniques/T1098/006/) · TA0003 Persistence, TA0004 Privilege Escalation
- **High** — A cluster-wide admin binding can preserve unrestricted access.
- **Source** — Kubernetes audit with verb mapped to operation, stage to description and requestBody.roleRef.name to target group. One matching event.
- **False positives** — Platform bootstrap and break-glass operations. **Tune** — Exclude known cluster bootstrap identities after confirming binding subjects.

### Linux

**A Bash command appends to an SSH authorized keys file** · Direct · [Sigma](05-installation/linux/ckc_ssh_key_append.yml) · [YARA-L](../google-secops-yaral/linux-macos/ckc_ssh_key_append.yaral) · [CQL](../crowdstrike-cql/linux-macos/ckc_ssh_key_append.cql) · [S1QL](../sentinelone-dv/linux-macos/ckc_ssh_key_append.s1ql)

- [T1098 Account Manipulation → T1098.004 SSH Authorized Keys](https://attack.mitre.org/techniques/T1098/004/) · TA0003 Persistence, TA0004 Privilege Escalation
- **High** — An added key may bypass account password rotation.
- **Source** — Linux process creation with full image, command line. One matching event.
- **False positives** — Infrastructure provisioning. **Tune** — Verify key fingerprint and approved provisioning windows.

**Systemd links a service unit from temporary storage** · Direct · [Sigma](05-installation/linux/ckc_systemd_link_tmp.yml) · [YARA-L](../google-secops-yaral/linux-macos/ckc_systemd_link_tmp.yaral) · [CQL](../crowdstrike-cql/linux-macos/ckc_systemd_link_tmp.cql) · [S1QL](../sentinelone-dv/linux-macos/ckc_systemd_link_tmp.s1ql)

- [T1543 Create or Modify System Process → T1543.002 Systemd Service](https://attack.mitre.org/techniques/T1543/002/) · TA0003 Persistence, TA0004 Privilege Escalation
- **High** — Linked untrusted unit files can control later service execution.
- **Source** — Linux process creation with full image, command line. One matching event.
- **False positives** — Short-lived development sandboxes. **Tune** — Exclude disposable build hosts and inspect backing units.

### Microsoft 365

**Exchange adds recipient permissions for another principal** · Direct · [Sigma](05-installation/microsoft-365/ckc_mail_delegate.yml) · [YARA-L](../google-secops-yaral/email-security/ckc_mail_delegate.yaral)

- [T1098 Account Manipulation → T1098.002 Additional Email Delegate Permissions](https://attack.mitre.org/techniques/T1098/002/) · TA0003 Persistence, TA0004 Privilege Escalation
- **High** — Delegated access permits impersonation after password changes.
- **Source** — Microsoft 365 unified audit Exchange admin records. One matching event.
- **False positives** — Shared mailbox provisioning. **Tune** — Verify the trustee and suppress approved service desk changes by mailbox.

### Network appliances

**A network administrator removes an access control list or detaches a packet filter** · Direct · [Sigma](05-installation/network-appliances/ckc_edge_filter_removal.yml) · [YARA-L](../google-secops-yaral/network-firewall/ckc_edge_filter_removal.yaral)

- [T1686 Disable or Modify System Firewall → T1686.002 Network Device Firewall](https://attack.mitre.org/techniques/T1686/002/) · TA0112 Defense Impairment
- **High** — Removing a filter changes reachability across trust boundaries.
- **Source** — Cisco IOS or NX-OS AAA command accounting with normalized command text. One matching event.
- **False positives** — Routing migrations and emergency policy corrections. **Tune** — Constrain by management identity and match approved configuration change records.

### OpenAI

**An OpenAI actor creates three service accounts in five minutes** · Partial · [Sigma](05-installation/openai/ckc_openai_service_accounts.yml) · [YARA-L](../google-secops-yaral/ai-ml-threats/ckc_openai_service_accounts.yaral)

- [T1136 Create Account → T1136.003 Cloud Account](https://attack.mitre.org/techniques/T1136/003/) · TA0003 Persistence
- **Medium** — Service identities can extend access but may be created during rollout.
- **Source** — OpenAI organization audit API with session user and normalized event type in summary. 3 distinct metadata.id values per principal.user.userid in 5m.
- **False positives** — Environment provisioning batches. **Tune** — Review account owners, target projects and provisioning automation before escalation.

### VMware vCenter

**vCenter records a permission addition on a managed resource** · Partial · [Sigma](05-installation/vmware-vcenter/ckc_vcenter_permission.yml) · [YARA-L](../google-secops-yaral/virtualization/ckc_vcenter_permission.yaral)

- [T1098 Account Manipulation](https://attack.mitre.org/techniques/T1098/) · TA0003 Persistence, TA0004 Privilege Escalation
- **Medium** — A permission was added but the role and scope still need verification.
- **Source** — VMware vCenter event name and target object. One matching event.
- **False positives** — Virtualization team onboarding. **Tune** — Prioritize root inventory and propagated administrator grants.

### Windows

**Windows event utility clears the Security log** · Direct · [Sigma](05-installation/windows/ckc_audit_clear.yml) · [YARA-L](../google-secops-yaral/windows-endpoint/ckc_audit_clear.yaral) · [CQL](../crowdstrike-cql/windows-endpoint/ckc_audit_clear.cql) · [S1QL](../sentinelone-dv/windows-endpoint/ckc_audit_clear.s1ql)

- [T1685 Disable or Modify Tools → T1685.005 Clear Windows Event Logs](https://attack.mitre.org/techniques/T1685/005/) · TA0112 Defense Impairment
- **High** — Loss of local evidence can conceal further activity.
- **Source** — Windows process creation with full image, command line. One matching event.
- **False positives** — Forensic lab resets. **Tune** — Limit to documented maintenance and confirm Windows event 1102.

**Service Control creates a service referencing a temporary path** · Direct · [Sigma](05-installation/windows/ckc_service_temp.yml) · [YARA-L](../google-secops-yaral/windows-endpoint/ckc_service_temp.yaral) · [CQL](../crowdstrike-cql/windows-endpoint/ckc_service_temp.cql) · [S1QL](../sentinelone-dv/windows-endpoint/ckc_service_temp.s1ql)

- [T1543 Create or Modify System Process → T1543.003 Windows Service](https://attack.mitre.org/techniques/T1543/003/) · TA0003 Persistence, TA0004 Privilege Escalation
- **High** — A writable path can supply a privileged service executable.
- **Source** — Windows process creation with full image, command line. One matching event.
- **False positives** — Legacy update agents. **Tune** — Confirm signer and service binary ownership before tuning.

**Task Scheduler receives a task creation command referencing encoded PowerShell** · Direct · [Sigma](05-installation/windows/ckc_task_encoded.yml) · [YARA-L](../google-secops-yaral/windows-endpoint/ckc_task_encoded.yaral) · [CQL](../crowdstrike-cql/windows-endpoint/ckc_task_encoded.cql) · [S1QL](../sentinelone-dv/windows-endpoint/ckc_task_encoded.s1ql)

- [T1053 Scheduled Task/Job → T1053.005 Scheduled Task](https://attack.mitre.org/techniques/T1053/005/) · TA0002 Execution, TA0003 Persistence, TA0004 Privilege Escalation
- **High** — A recurring interpreter can restore access after reboot.
- **Source** — Windows process creation with full image, command line. One matching event.
- **False positives** — Endpoint management jobs. **Tune** — Restrict exceptions to reviewed task names and signed management parents.

### macOS

**Launchctl bootstraps a per-user launch agent** · Direct · [Sigma](05-installation/macos/ckc_launch_agent.yml) · [YARA-L](../google-secops-yaral/linux-macos/ckc_launch_agent.yaral) · [CQL](../crowdstrike-cql/linux-macos/ckc_launch_agent.cql) · [S1QL](../sentinelone-dv/linux-macos/ckc_launch_agent.s1ql)

- [T1543 Create or Modify System Process → T1543.001 Launch Agent](https://attack.mitre.org/techniques/T1543/001/) · TA0003 Persistence, TA0004 Privilege Escalation
- **High** — An agent can run again at user login.
- **Source** — macOS process creation with full image, command line. One matching event.
- **False positives** — User application installation. **Tune** — Scope exclusions to signed applications and expected plist paths.

## 6. Command and control

Command and Control includes outbound channels and follow-on tools. Evaluate direction, protocol and cadence. The same HTTP service used to send business data belongs to Exfiltration in stage 7.

### DNS resolvers

**A client requests 30 distinct long TXT names** · Partial · [Sigma](06-command-and-control/dns-resolvers/ckc_dns_txt_fanout.yml) · [YARA-L](../google-secops-yaral/dns/ckc_dns_txt_fanout.yaral)

- [T1071 Application Layer Protocol → T1071.004 DNS](https://attack.mitre.org/techniques/T1071/004/) · TA0011 Command and Control
- **High** — Rapid distinct long labels can carry tasking or encoded data.
- **Source** — Recursive resolver questions retaining the originating client IP. 30 distinct network.dns.questions.name values per principal.ip in 5m.
- **False positives** — DKIM lookups and device telemetry. **Tune** — Exclude mail relays and stable approved domains then inspect shared suffixes.

### Linux

**SSH requests reverse forwarding with failure enforcement** · Direct · [Sigma](06-command-and-control/linux/ckc_ssh_reverse.yml) · [YARA-L](../google-secops-yaral/linux-macos/ckc_ssh_reverse.yaral) · [CQL](../crowdstrike-cql/linux-macos/ckc_ssh_reverse.cql) · [S1QL](../sentinelone-dv/linux-macos/ckc_ssh_reverse.s1ql)

- [T1572 Protocol Tunneling](https://attack.mitre.org/techniques/T1572/) · TA0011 Command and Control
- **High** — A persistent reverse tunnel may cross segmentation controls.
- **Source** — Linux process creation with full image, command line. One matching event.
- **False positives** — Managed reverse tunnels. **Tune** — Restrict to documented bastions and automation identities.

### Network firewall

**Application inspection permits SSH on an outbound TLS port** · Direct · [Sigma](06-command-and-control/network-firewall/ckc_protocol_tunnel.yml) · [YARA-L](../google-secops-yaral/network-firewall/ckc_protocol_tunnel.yaral)

- [T1571 Non-Standard Port](https://attack.mitre.org/techniques/T1571/) · TA0011 Command and Control
- **High** — A protocol mismatch can bypass network egress policy.
- **Source** — Application-aware firewall with protocol classification and ALLOW disposition. One matching event.
- **False positives** — Authorized bastions and developer proxies. **Tune** — Verify protocol fingerprint and exclude approved tunnel endpoints.

### Web proxy

**A client repeatedly polls a messaging bot API** · Partial · [Sigma](06-command-and-control/web-proxy/ckc_bot_polling.yml) · [YARA-L](../google-secops-yaral/web-proxy/ckc_bot_polling.yaral)

- [T1071 Application Layer Protocol → T1071.001 Web Protocols](https://attack.mitre.org/techniques/T1071/001/) · TA0011 Command and Control
- **High** — Repeated bot update requests can receive remote instructions.
- **Source** — Decrypted secure web proxy URL paths with user attribution removed from alerts. 12 distinct metadata.id values per principal.ip in 10m.
- **False positives** — Chat operations bots. **Tune** — Allow known integration hosts and redact tokens before storage.

### Windows

**Certificate utility references URL caching and an HTTPS source** · Direct · [Sigma](06-command-and-control/windows/ckc_certutil_transfer.yml) · [YARA-L](../google-secops-yaral/windows-endpoint/ckc_certutil_transfer.yaral) · [CQL](../crowdstrike-cql/windows-endpoint/ckc_certutil_transfer.cql) · [S1QL](../sentinelone-dv/windows-endpoint/ckc_certutil_transfer.s1ql)

- [T1105 Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/) · TA0011 Command and Control
- **High** — The utility may transfer a second stage without a browser.
- **Source** — Windows process creation with full image, command line. One matching event.
- **False positives** — Certificate chain validation and administrative troubleshooting. **Tune** — Review destinations against approved certificate authorities and verify written files.

**Plink requests a reverse port forward without an interactive shell** · Direct · [Sigma](06-command-and-control/windows/ckc_plink_reverse.yml) · [YARA-L](../google-secops-yaral/vpn-remote-access/ckc_plink_reverse.yaral) · [CQL](../crowdstrike-cql/vpn-remote-access/ckc_plink_reverse.cql) · [S1QL](../sentinelone-dv/vpn-remote-access/ckc_plink_reverse.s1ql)

- [T1572 Protocol Tunneling](https://attack.mitre.org/techniques/T1572/) · TA0011 Command and Control
- **High** — A reverse tunnel exposes internal services through an outbound session.
- **Source** — Windows process creation with full image, command line. One matching event.
- **False positives** — Vendor support sessions. **Tune** — Approve named support destinations and verified time windows.

**AnyDesk installation requests automatic startup** · Partial · [Sigma](06-command-and-control/windows/ckc_rmm_unattended.yml) · [YARA-L](../google-secops-yaral/windows-endpoint/ckc_rmm_unattended.yaral) · [CQL](../crowdstrike-cql/windows-endpoint/ckc_rmm_unattended.cql) · [S1QL](../sentinelone-dv/windows-endpoint/ckc_rmm_unattended.s1ql)

- [T1219 Remote Access Tools → T1219.002 Remote Desktop Software](https://attack.mitre.org/techniques/T1219/002/) · TA0011 Command and Control
- **High** — Unapproved unattended access can provide durable remote control.
- **Source** — Windows process creation with full image, command line. One matching event.
- **False positives** — Authorized remote support installation. **Tune** — Check deployment agent, signer and support ticket.

## 7. Actions on objectives

Discovery, credential theft and lateral movement are enabling steps without separate kill chain stages. Group them with Collection, Exfiltration and Impact after foothold. Stealth may accompany any step. Service hijacking can be the objective even when no data leaves.

### Active Directory

**One client requests RC4 tickets for ten distinct service accounts** · Partial · [Sigma](07-actions-on-objectives/active-directory/ckc_rc4_service_sweep.yml) · [YARA-L](../google-secops-yaral/identity-saas/ckc_rc4_service_sweep.yaral)

- [T1558 Steal or Forge Kerberos Tickets → T1558.003 Kerberoasting](https://attack.mitre.org/techniques/T1558/003/) · TA0006 Credential Access
- **High** — Unusual ticket diversity can indicate collection for offline credential attacks.
- **Source** — Domain controller 4769 with ServiceName mapped to target user and TicketEncryptionType in description. 10 distinct target.user.userid values per principal.ip in 5m.
- **False positives** — Legacy application pools and RC4 compatibility. **Tune** — Exclude known legacy services and compare to the client baseline.

**A domain audit records use of the replicate directory changes all right** · Partial · [Sigma](07-actions-on-objectives/active-directory/ckc_replication_rights.yml) · [YARA-L](../google-secops-yaral/identity-saas/ckc_replication_rights.yaral)

- [T1003 OS Credential Dumping → T1003.006 DCSync](https://attack.mitre.org/techniques/T1003/006/) · TA0006 Credential Access
- **High** — Unexpected replication access can expose domain credentials.
- **Source** — Domain controller 4662 records with directory access SACL and Properties GUIDs in description. One matching event.
- **False positives** — Domain controllers and approved directory synchronization. **Tune** — Check subject SID and device against replication inventory and confirm domain root access.

### Amazon Bedrock

**One CloudTrail principal issues 500 Bedrock inference requests** · Partial · [Sigma](07-actions-on-objectives/amazon-bedrock/ckc_bedrock_cost.yml) · [YARA-L](../google-secops-yaral/ai-ml-threats/ckc_bedrock_cost.yaral)

- [T1496 Resource Hijacking → T1496.004 Cloud Service Hijacking](https://attack.mitre.org/techniques/T1496/004/) · TA0040 Impact
- **High** — High call volume can indicate unauthorized paid inference but does not prove charges.
- **Source** — Bedrock runtime CloudTrail inference records with normalized caller identity. 500 distinct metadata.id values per principal.user.userid in 5m.
- **False positives** — Load tests and production batch inference. **Tune** — Baseline by workload and check token usage, errors and actual cost.

### Cloud DLP

**A sensitive outbound file upload to personal cloud storage is allowed** · Direct · [Sigma](07-actions-on-objectives/cloud-dlp/ckc_storage_dlp.yml) · [YARA-L](../google-secops-yaral/database-dlp-storage/ckc_storage_dlp.yaral)

- [T1567 Exfiltration Over Web Service → T1567.002 Exfiltration to Cloud Storage](https://attack.mitre.org/techniques/T1567/002/) · TA0010 Exfiltration
- **High** — An observed sensitive transfer outside managed storage can be a breach.
- **Source** — DLP file transfer record with confirmed personal tenant and sensitive content policy. One matching event.
- **False positives** — Approved legal exchanges and business partners. **Tune** — Require a final allowed upload and review recipient tenant exceptions.

### CyberArk

**One vault user generates ten password retrieval records** · Partial · [Sigma](07-actions-on-objectives/cyberark/ckc_vault_retrieval.yml) · [YARA-L](../google-secops-yaral/secrets-pam/ckc_vault_retrieval.yaral)

- [T1555 Credentials from Password Stores → T1555.005 Password Managers](https://attack.mitre.org/techniques/T1555/005/) · TA0006 Credential Access
- **High** — Interactive password retrieval at scale can enable privileged takeover.
- **Source** — CyberArk PAM English audit messages with operator identity. 10 distinct metadata.id values per principal.user.userid in 5m.
- **False positives** — Automated rotation and connection brokers. **Tune** — Exclude verified CPM and broker users and check unique account targets.

### Database audit

**A database statement exports rows to an external storage location** · Partial · [Sigma](07-actions-on-objectives/database-audit/ckc_sql_export.yml) · [YARA-L](../google-secops-yaral/database-dlp-storage/ckc_sql_export.yaral)

- [T1213 Data from Information Repositories → T1213.006 Databases](https://attack.mitre.org/techniques/T1213/006/) · TA0009 Collection
- **High** — Database-native extraction can bypass endpoint visibility.
- **Source** — SQL audit normalized statement description with actor identity. One matching event.
- **False positives** — Data warehouse exports and analytics pipelines. **Tune** — Exclude scheduled roles and validate destination ownership.

### GCP

**Compute audit records a burst of snapshot deletion requests** · Direct · [Sigma](07-actions-on-objectives/gcp/ckc_delete_backup.yml) · [YARA-L](../google-secops-yaral/cloud-infrastructure/ckc_delete_backup.yaral)

- [T1490 Inhibit System Recovery](https://attack.mitre.org/techniques/T1490/) · TA0040 Impact
- **High** — Deletion across snapshots may remove recovery options.
- **Source** — GCP Compute Admin Activity snapshot delete methods. 5 distinct target.resource.name values per principal.user.userid in 10m.
- **False positives** — Automated retention and snapshot consolidation. **Tune** — Validate resource names and permit only expected retention identities.

### GitHub

**One identity downloads archives of eight repositories** · Partial · [Sigma](07-actions-on-objectives/github/ckc_repo_archive.yml) · [YARA-L](../google-secops-yaral/source-control/ckc_repo_archive.yaral)

- [T1213 Data from Information Repositories → T1213.003 Code Repositories](https://attack.mitre.org/techniques/T1213/003/) · TA0009 Collection
- **High** — Broad source code collection may expose secrets or IP.
- **Source** — GitHub JSON enterprise audit with action and repository full name. 8 distinct target.resource.name values per principal.user.userid in 15m.
- **False positives** — Scheduled repository backups. **Tune** — Exclude backup apps by verified identity and source.

### Google Vertex AI

**One caller issues 500 Vertex generative inference requests** · Partial · [Sigma](07-actions-on-objectives/google-vertex-ai/ckc_vertex_cost.yml) · [YARA-L](../google-secops-yaral/ai-ml-threats/ckc_vertex_cost.yaral)

- [T1496 Resource Hijacking → T1496.004 Cloud Service Hijacking](https://attack.mitre.org/techniques/T1496/004/) · TA0040 Impact
- **High** — Bursts can indicate quota abuse or hijacked credentials.
- **Source** — GCP Data Access audit PredictionService calls with per-request identity. 500 distinct metadata.id values per principal.user.userid in 5m.
- **False positives** — Planned batch evaluation. **Tune** — Tune by project and correlate with spend and service quotas.

### Internal firewall

**A source reaches 25 distinct destinations on management port 5985** · Partial · [Sigma](07-actions-on-objectives/internal-firewall/ckc_east_west_scan.yml) · [YARA-L](../google-secops-yaral/network-firewall/ckc_east_west_scan.yaral)

- [T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/) · TA0007 Discovery
- **Medium** — Fan-out indicates discovery but does not show authentication.
- **Source** — Internal firewall with east-west label in description. 25 distinct target.ip values per principal.ip in 5m.
- **False positives** — Patch orchestration and vulnerability management. **Tune** — Exclude verified management subnets and check direction at the sensor.

### Linux

**A Bash process explicitly references history clearing** · Direct · [Sigma](07-actions-on-objectives/linux/ckc_history_clear.yml) · [YARA-L](../google-secops-yaral/linux-macos/ckc_history_clear.yaral) · [CQL](../crowdstrike-cql/linux-macos/ckc_history_clear.cql) · [S1QL](../sentinelone-dv/linux-macos/ckc_history_clear.s1ql)

- [T1070 Indicator Removal → T1070.003 Clear Command History](https://attack.mitre.org/techniques/T1070/003/) · TA0005 Stealth
- **Medium** — Loss of command evidence can mask follow-on collection.
- **Source** — Linux process creation with full image, command line. One matching event.
- **False positives** — Disposable CI environments. **Tune** — Check interactive sessions and exclude only ephemeral build pools.

### Microsoft 365

**An Exchange inbox rule forwards mail to a recipient outside the organization** · Direct · [Sigma](07-actions-on-objectives/microsoft-365/ckc_external_forward.yml) · [YARA-L](../google-secops-yaral/email-security/ckc_external_forward.yaral)

- [T1114 Email Collection → T1114.003 Email Forwarding Rule](https://attack.mitre.org/techniques/T1114/003/) · TA0009 Collection
- **High** — A persistent rule can silently copy future messages.
- **Source** — Exchange audit enriched with external recipient classification and forwarding operation. One matching event.
- **False positives** — Approved help desk and partner mail flows. **Tune** — Verify recipient domain ownership and scope exceptions to named mailboxes.

**One user downloads 60 distinct SharePoint objects** · Partial · [Sigma](07-actions-on-objectives/microsoft-365/ckc_sharepoint_download.yml) · [YARA-L](../google-secops-yaral/email-security/ckc_sharepoint_download.yaral)

- [T1213 Data from Information Repositories → T1213.002 Sharepoint](https://attack.mitre.org/techniques/T1213/002/) · TA0009 Collection
- **High** — Large collections can precede off-platform transfer.
- **Source** — Microsoft 365 SharePoint FileDownloaded operations with object identifiers. 60 distinct target.resource.name values per principal.user.userid in 10m.
- **False positives** — Library sync and site migration. **Tune** — Require distinct full object paths and separate migration accounts.

### VMware vCenter

**One operator powers off five distinct virtual machines** · Partial · [Sigma](07-actions-on-objectives/vmware-vcenter/ckc_mass_vm_shutdown.yml) · [YARA-L](../google-secops-yaral/virtualization/ckc_mass_vm_shutdown.yaral)

- [T1529 System Shutdown/Reboot](https://attack.mitre.org/techniques/T1529/) · TA0040 Impact
- **High** — Rapid shutdown can interrupt multiple dependent services.
- **Source** — vCenter VmPoweredOffEvent with operator and unique VM name. 5 distinct target.resource.name values per principal.user.userid in 10m.
- **False positives** — Cluster maintenance or disaster recovery. **Tune** — Correlate with approved change windows and distinguish HA failover.

### Windows

**Windows backup utility requests catalog deletion** · Direct · [Sigma](07-actions-on-objectives/windows/ckc_delete_backup_catalog.yml) · [YARA-L](../google-secops-yaral/windows-endpoint/ckc_delete_backup_catalog.yaral) · [CQL](../crowdstrike-cql/windows-endpoint/ckc_delete_backup_catalog.cql) · [S1QL](../sentinelone-dv/windows-endpoint/ckc_delete_backup_catalog.s1ql)

- [T1490 Inhibit System Recovery](https://attack.mitre.org/techniques/T1490/) · TA0040 Impact
- **High** — Catalog removal can frustrate recovery before destructive activity.
- **Source** — Windows process creation with full image, command line. One matching event.
- **False positives** — Recovery troubleshooting. **Tune** — Check backup operator and recovery ticket.

**Rundll32 references the COM services library minidump export** · Partial · [Sigma](07-actions-on-objectives/windows/ckc_lsass_dump.yml) · [YARA-L](../google-secops-yaral/windows-endpoint/ckc_lsass_dump.yaral) · [CQL](../crowdstrike-cql/windows-endpoint/ckc_lsass_dump.cql) · [S1QL](../sentinelone-dv/windows-endpoint/ckc_lsass_dump.s1ql)

- [T1003 OS Credential Dumping → T1003.001 LSASS Memory](https://attack.mitre.org/techniques/T1003/001/) · TA0006 Credential Access
- **High** — The dump mechanism is consistent with credential access but the target must be confirmed.
- **Source** — Windows process creation with full image, command line. One matching event.
- **False positives** — Approved crash diagnostics. **Tune** — Verify the target PID and require incident approval for LSASS access.

### Windows security audit

**One actor accesses administrative shares on five systems** · Partial · [Sigma](07-actions-on-objectives/windows-security-audit/ckc_remote_admin_share.yml) · [YARA-L](../google-secops-yaral/identity-saas/ckc_remote_admin_share.yaral)

- [T1021 Remote Services → T1021.002 SMB/Windows Admin Shares](https://attack.mitre.org/techniques/T1021/002/) · TA0008 Lateral Movement
- **High** — Rapid administrative share access may enable lateral movement.
- **Source** — Forwarded Windows 5140 share access with server mapped to target hostname and ShareName to description. 5 distinct target.hostname values per principal.user.userid, principal.ip in 10m.
- **False positives** — Help desk software and endpoint deployment. **Tune** — Exclude approved management servers and verify related logon events.

## Coverage summary

The 64 families map to **58 distinct exact ATT&CK IDs**. 29 have at least one direct observation and 29 have partial evidence only. The pack does not inherit parent or sibling coverage. [All active technique and sub-technique rows](pack-coverage.csv) are scoped to this pack, excluding unrelated detections in the repository. The Navigator layer colors direct observations green and partial observations amber. Uncolored entries have no rule here.

### At least one direct rule

| ATT&CK | Stage and implementation |
|---|---|
| [T1053.005 Scheduled Task](https://attack.mitre.org/techniques/T1053/005/) | 5 [ckc_task_encoded](05-installation/windows/ckc_task_encoded.yml) |
| [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/) | 4 [ckc_sql_encoded_ps](04-exploitation/sql-server/ckc_sql_encoded_ps.yml), 4 [ckc_word_encoded_ps](04-exploitation/windows/ckc_word_encoded_ps.yml) |
| [T1059.002 AppleScript](https://attack.mitre.org/techniques/T1059/002/) | 4 [ckc_apple_script_shell](04-exploitation/macos/ckc_apple_script_shell.yml) |
| [T1059.003 Windows Command Shell](https://attack.mitre.org/techniques/T1059/003/) | 4 [ckc_sap_shell](04-exploitation/sap-on-windows/ckc_sap_shell.yml) |
| [T1059.004 Unix Shell](https://attack.mitre.org/techniques/T1059/004/) | 4 [ckc_web_shell_fetch](04-exploitation/linux/ckc_web_shell_fetch.yml) |
| [T1070.003 Clear Command History](https://attack.mitre.org/techniques/T1070/003/) | 7 [ckc_history_clear](07-actions-on-objectives/linux/ckc_history_clear.yml) |
| [T1078.004 Cloud Accounts](https://attack.mitre.org/techniques/T1078/004/) | 4 [ckc_root_access](04-exploitation/aws/ckc_root_access.yml) |
| [T1098.001 Additional Cloud Credentials](https://attack.mitre.org/techniques/T1098/001/) | 5 [ckc_login_profile](05-installation/aws/ckc_login_profile.yml), 5 [ckc_service_account_key](05-installation/gcp/ckc_service_account_key.yml) |
| [T1098.002 Additional Email Delegate Permissions](https://attack.mitre.org/techniques/T1098/002/) | 5 [ckc_mail_delegate](05-installation/microsoft-365/ckc_mail_delegate.yml) |
| [T1098.003 Additional Cloud Roles](https://attack.mitre.org/techniques/T1098/003/) | 5 [ckc_role_assignment](05-installation/entra-id/ckc_role_assignment.yml) |
| [T1098.004 SSH Authorized Keys](https://attack.mitre.org/techniques/T1098/004/) | 5 [ckc_ssh_key_append](05-installation/linux/ckc_ssh_key_append.yml) |
| [T1098.006 Additional Container Cluster Roles](https://attack.mitre.org/techniques/T1098/006/) | 5 [ckc_cluster_admin_binding](05-installation/kubernetes/ckc_cluster_admin_binding.yml) |
| [T1098.007 Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/) | 5 [ckc_privileged_group_add](05-installation/active-directory/ckc_privileged_group_add.yml) |
| [T1105 Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/) | 6 [ckc_certutil_transfer](06-command-and-control/windows/ckc_certutil_transfer.yml) |
| [T1114.003 Email Forwarding Rule](https://attack.mitre.org/techniques/T1114/003/) | 7 [ckc_external_forward](07-actions-on-objectives/microsoft-365/ckc_external_forward.yml) |
| [T1218.005 Mshta](https://attack.mitre.org/techniques/T1218/005/) | 4 [ckc_mshta_remote](04-exploitation/windows/ckc_mshta_remote.yml) |
| [T1490 Inhibit System Recovery](https://attack.mitre.org/techniques/T1490/) | 7 [ckc_delete_backup](07-actions-on-objectives/gcp/ckc_delete_backup.yml), 7 [ckc_delete_backup_catalog](07-actions-on-objectives/windows/ckc_delete_backup_catalog.yml) |
| [T1543.001 Launch Agent](https://attack.mitre.org/techniques/T1543/001/) | 5 [ckc_launch_agent](05-installation/macos/ckc_launch_agent.yml) |
| [T1543.002 Systemd Service](https://attack.mitre.org/techniques/T1543/002/) | 5 [ckc_systemd_link_tmp](05-installation/linux/ckc_systemd_link_tmp.yml) |
| [T1543.003 Windows Service](https://attack.mitre.org/techniques/T1543/003/) | 5 [ckc_service_temp](05-installation/windows/ckc_service_temp.yml) |
| [T1556.009 Conditional Access Policies](https://attack.mitre.org/techniques/T1556/009/) | 5 [ckc_disable_conditional_access](05-installation/entra-id/ckc_disable_conditional_access.yml) |
| [T1567.002 Exfiltration to Cloud Storage](https://attack.mitre.org/techniques/T1567/002/) | 7 [ckc_storage_dlp](07-actions-on-objectives/cloud-dlp/ckc_storage_dlp.yml) |
| [T1571 Non-Standard Port](https://attack.mitre.org/techniques/T1571/) | 6 [ckc_protocol_tunnel](06-command-and-control/network-firewall/ckc_protocol_tunnel.yml) |
| [T1572 Protocol Tunneling](https://attack.mitre.org/techniques/T1572/) | 6 [ckc_ssh_reverse](06-command-and-control/linux/ckc_ssh_reverse.yml), 6 [ckc_plink_reverse](06-command-and-control/windows/ckc_plink_reverse.yml) |
| [T1609 Container Administration Command](https://attack.mitre.org/techniques/T1609/) | 4 [ckc_exec_shell](04-exploitation/kubernetes/ckc_exec_shell.yml) |
| [T1651 Cloud Administration Command](https://attack.mitre.org/techniques/T1651/) | 4 [ckc_vm_run_command](04-exploitation/azure/ckc_vm_run_command.yml) |
| [T1685.002 Disable or Modify Cloud Log](https://attack.mitre.org/techniques/T1685/002/) | 5 [ckc_stop_trail](05-installation/aws/ckc_stop_trail.yml), 5 [ckc_diagnostics_delete](05-installation/azure/ckc_diagnostics_delete.yml) |
| [T1685.005 Clear Windows Event Logs](https://attack.mitre.org/techniques/T1685/005/) | 5 [ckc_audit_clear](05-installation/windows/ckc_audit_clear.yml) |
| [T1686.002 Network Device Firewall](https://attack.mitre.org/techniques/T1686/002/) | 5 [ckc_edge_filter_removal](05-installation/network-appliances/ckc_edge_filter_removal.yml) |

### Partial visibility only

| ATT&CK | Stage and implementation |
|---|---|
| [T1003.001 LSASS Memory](https://attack.mitre.org/techniques/T1003/001/) | 7 [ckc_lsass_dump](07-actions-on-objectives/windows/ckc_lsass_dump.yml) |
| [T1003.006 DCSync](https://attack.mitre.org/techniques/T1003/006/) | 7 [ckc_replication_rights](07-actions-on-objectives/active-directory/ckc_replication_rights.yml) |
| [T1021.002 SMB/Windows Admin Shares](https://attack.mitre.org/techniques/T1021/002/) | 7 [ckc_remote_admin_share](07-actions-on-objectives/windows-security-audit/ckc_remote_admin_share.yml) |
| [T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/) | 7 [ckc_east_west_scan](07-actions-on-objectives/internal-firewall/ckc_east_west_scan.yml) |
| [T1071.001 Web Protocols](https://attack.mitre.org/techniques/T1071/001/) | 6 [ckc_bot_polling](06-command-and-control/web-proxy/ckc_bot_polling.yml) |
| [T1071.004 DNS](https://attack.mitre.org/techniques/T1071/004/) | 6 [ckc_dns_txt_fanout](06-command-and-control/dns-resolvers/ckc_dns_txt_fanout.yml) |
| [T1098 Account Manipulation](https://attack.mitre.org/techniques/T1098/) | 5 [ckc_vcenter_permission](05-installation/vmware-vcenter/ckc_vcenter_permission.yml) |
| [T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/) | 4 [ckc_idp_spray](04-exploitation/entra-id-and-okta/ckc_idp_spray.yml) |
| [T1133 External Remote Services](https://attack.mitre.org/techniques/T1133/) | 4 [ckc_vpn_anonymous_login](04-exploitation/vpn-appliances/ckc_vpn_anonymous_login.yml) |
| [T1136.003 Cloud Account](https://attack.mitre.org/techniques/T1136/003/) | 5 [ckc_openai_service_accounts](05-installation/openai/ckc_openai_service_accounts.yml) |
| [T1189 Drive-by Compromise](https://attack.mitre.org/techniques/T1189/) | 3 [ckc_drive_by_verdict](03-delivery/web-proxy/ckc_drive_by_verdict.yml) |
| [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) | 4 [ckc_allowed_injection](04-exploitation/public-waf/ckc_allowed_injection.yml) |
| [T1195.002 Compromise Software Supply Chain](https://attack.mitre.org/techniques/T1195/002/) | 3 [ckc_unsigned_release](03-delivery/github-and-ci/ckc_unsigned_release.yml) |
| [T1203 Exploitation for Client Execution](https://attack.mitre.org/techniques/T1203/) | 4 [ckc_exploit_prevention](04-exploitation/endpoint-protection/ckc_exploit_prevention.yml) |
| [T1213.002 Sharepoint](https://attack.mitre.org/techniques/T1213/002/) | 7 [ckc_sharepoint_download](07-actions-on-objectives/microsoft-365/ckc_sharepoint_download.yml) |
| [T1213.003 Code Repositories](https://attack.mitre.org/techniques/T1213/003/) | 7 [ckc_repo_archive](07-actions-on-objectives/github/ckc_repo_archive.yml) |
| [T1213.006 Databases](https://attack.mitre.org/techniques/T1213/006/) | 7 [ckc_sql_export](07-actions-on-objectives/database-audit/ckc_sql_export.yml) |
| [T1219.002 Remote Desktop Software](https://attack.mitre.org/techniques/T1219/002/) | 6 [ckc_rmm_unattended](06-command-and-control/windows/ckc_rmm_unattended.yml) |
| [T1496.004 Cloud Service Hijacking](https://attack.mitre.org/techniques/T1496/004/) | 7 [ckc_bedrock_cost](07-actions-on-objectives/amazon-bedrock/ckc_bedrock_cost.yml), 7 [ckc_vertex_cost](07-actions-on-objectives/google-vertex-ai/ckc_vertex_cost.yml) |
| [T1529 System Shutdown/Reboot](https://attack.mitre.org/techniques/T1529/) | 7 [ckc_mass_vm_shutdown](07-actions-on-objectives/vmware-vcenter/ckc_mass_vm_shutdown.yml) |
| [T1555.005 Password Managers](https://attack.mitre.org/techniques/T1555/005/) | 7 [ckc_vault_retrieval](07-actions-on-objectives/cyberark/ckc_vault_retrieval.yml) |
| [T1558.003 Kerberoasting](https://attack.mitre.org/techniques/T1558/003/) | 7 [ckc_rc4_service_sweep](07-actions-on-objectives/active-directory/ckc_rc4_service_sweep.yml) |
| [T1566.001 Spearphishing Attachment](https://attack.mitre.org/techniques/T1566/001/) | 3 [ckc_delivered_archive_lure](03-delivery/email-gateway/ckc_delivered_archive_lure.yml) |
| [T1566.002 Spearphishing Link](https://attack.mitre.org/techniques/T1566/002/) | 3 [ckc_delivered_credential_link](03-delivery/microsoft-365/ckc_delivered_credential_link.yml) |
| [T1583.001 Domains](https://attack.mitre.org/techniques/T1583/001/) | 2 [ckc_lookalike_domain](02-weaponization/threat-intelligence/ckc_lookalike_domain.yml) |
| [T1595.001 Scanning IP Blocks](https://attack.mitre.org/techniques/T1595/001/) | 1 [ckc_blocked_ip_sweep](01-reconnaissance/edge-firewall/ckc_blocked_ip_sweep.yml) |
| [T1595.002 Vulnerability Scanning](https://attack.mitre.org/techniques/T1595/002/) | 1 [ckc_vulnerability_probe](01-reconnaissance/public-waf/ckc_vulnerability_probe.yml) |
| [T1595.003 Wordlist Scanning](https://attack.mitre.org/techniques/T1595/003/) | 1 [ckc_web_path_sweep](01-reconnaissance/public-waf/ckc_web_path_sweep.yml) |
| [T1608.001 Upload Malware](https://attack.mitre.org/techniques/T1608/001/) | 2 [ckc_staged_payload](02-weaponization/threat-intelligence/ckc_staged_payload.yml) |

### Priority blind spots

| No rule in this pack | Reason |
|---|---|
| [T1593.003 Code Repositories](https://attack.mitre.org/techniques/T1593/003/) | Passive public repository searches take place outside managed accounts. |
| [T1587.001 Malware](https://attack.mitre.org/techniques/T1587/001/) | Private payload development occurs on adversary infrastructure. |
| [T1588.005 Exploits](https://attack.mitre.org/techniques/T1588/005/) | Exploit purchases need external intelligence or transaction evidence. |
| [T1566.004 Spearphishing Voice](https://attack.mitre.org/techniques/T1566/004/) | Voice phishing needs call and help desk evidence. |
| [T1204.002 Malicious File](https://attack.mitre.org/techniques/T1204/002/) | File-open and delivery correlation is absent. A shell child alone cannot establish the original file. |
| [T1068 Exploitation for Privilege Escalation](https://attack.mitre.org/techniques/T1068/) | Privilege exploitation needs build-specific exploit and privilege telemetry. |
| [T1547.001 Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/) | No registry rule in this pack. Review the existing repository Run-key rule separately. |
| [T1550.004 Web Session Cookie](https://attack.mitre.org/techniques/T1550/004/) | Session cookie replay needs device-bound session attribution. |
| [T1573 Encrypted Channel](https://attack.mitre.org/techniques/T1573/) | Encrypted traffic alone cannot establish an encrypted command channel. |
| [T1041 Exfiltration Over C2 Channel](https://attack.mitre.org/techniques/T1041/) | Data transfer requires linkage to an already identified control channel. |
| [T1486 Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/) | Encryption impact requires file-operation or ransomware verdict evidence beyond recovery tampering. |
