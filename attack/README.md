# Enterprise ATT&CK v20.1 audit

[Matrix](../kill-chain/coverage.csv) · [Navigator](../kill-chain/navigator.json) · [Per-family mappings](families.csv) · [Before and after tags](legacy-review.csv) · [Tactics](tactics.csv)

## Scope and counting

The review started from 309 native SIEM families, including the 64 Kill Chain Sigma definitions and 67 pairs of endpoint translations. It checked existing selections, event sources and platform scope. The [pinned MITRE STIX release](https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.1.json) supplies 706 active Enterprise attack patterns and 15 tactics. Catalog SHA-256 is 539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5. Revoked and deprecated objects are excluded. The frozen pack matrix retains the same ID, name and tactic catalog. ICS T0836 and MITRE ATLAS mappings are outside these totals.

| Review point | Direct | Partial only | Unmapped | IDs with evidence |
|---|---:|---:|---:|---:|
| Original rules after evidence review | 45 | 85 | 576 | 130 |
| With 25 additions | 61 | 92 | 553 | 153 |

- **Direct** means the selection observes the named act or attempt. A command line indicates intent to execute. An API event can be a request. Neither guarantees success.
- **Partial** means a proxy, a vendor verdict, an ambiguous condition or only one branch matches the technique. Review the raw event. A direct family takes precedence for an exact ID.
- **Context** preserves useful monitoring without technique credit. Examples include bare IOC matches, generic policy changes, lookup services, drive letters and operational failures. The 334 families include 88 direct, 191 partial and 55 context-only. No ATT&CK ID is inferred from a filename.
- Each exact ID counts once. A child never credits its parent or siblings. Tactics overlap. Read the native rule and platform counts for each ID. EDR searches may see a subset of the original behavior. A translation cannot independently promote the SIEM family. [Pack-only counts](../kill-chain/pack-coverage.csv) and [pack layer](../kill-chain/pack-navigator.json) remain separate.

## Corrections and priorities

The review revised technique sets on 151 of 245 non-pack families and aligned tactic metadata across active mappings. Examples include Windows log clearing T1685.005, cloud log impairment T1685.002, firewall changes T1686 and Linux audit impairment T1685.004. Use the [current Stealth](https://attack.mitre.org/tactics/TA0005/) and [Defense Impairment](https://attack.mitre.org/tactics/TA0112/) tactics. A lookup of a dynamic DNS service cannot establish fast flux. The generic AI gateway signal cannot distinguish T1698 from T1699. Unmapped family notes explain the excluded evidence.

### Remaining gaps

| Priority | Gap | Next evidence required |
|---|---|---|
| High | Session cookie replay T1550.004 and forged Kerberos tickets T1558.001 | Stable session identifiers, device binding and KDC issuance correlation. Browser file access and RC4 tickets do not prove replay. |
| High | Process injection T1055 and LSA secrets T1003.004 | Validated EDR memory and source/target process edges, or audited LSA secret reads. Command-line searches alone are inadequate. |
| High | WinRM T1021.006 and remote exploitation T1210 | Correlate successful attributed sessions with remote execution and exploit telemetry. Fan-out to a service port is discovery evidence. |
| High | Exfiltration over C2 T1041 | Join destination-specific control channel evidence with transfers. Large POSTs alone are insufficient. |
| Medium | Voice phishing T1566.004 | Join help desk call records, identity verification and subsequent account changes. |
| Structural | External preparation T1587.001 and passive research T1593.003 | Enterprise sensors rarely observe adversary infrastructure. Use external reporting without assuming the absence of activity. |

All 15 tactics have some signal. Reconnaissance and Resource Development have no direct coverage. Stealth has 136 uncredited IDs and lateral movement has 18. Select work using affected assets and available sensors, not ID count alone. The coverage matrix is an inventory, not a measured detection probability.

## Deployment

1. Validate the named fields in the exact parser version before enabling a rule. Single-event rules group for five minutes and use 30-minute suppression. Distinct-count rules require stable nonempty grouping keys, event IDs and consistent original timestamps. Maintain organization boundaries.
2. For Windows audit, map the [4768](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4768) PreAuthType, [4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) LogonType and [5136](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136) class and attribute into the stated description format. Enable DC and object auditing. Validate the target user and server fields, excluding collectors. Check SSH application and actor mapping. [Okta Classic push denial](https://developer.okta.com/docs/reference/api/event-types/) differs from Identity Engine events. MailItemsAccessed counts distinct mailbox owners, not individual messages.
3. Confirm CloudTrail S3 data events, bucket-only normalization for listings, and the ExpirationDays enrichment from enabled S3 lifecycle rules. Check Azure snapshot write versus create and GCP deletion retries. Enable AAA command accounting. The webhook rule needs inspected URL paths, response status and upload size. Redact tokens at ingestion.
4. Use STRING lists ai_gateway_products, ai_direct_injection_verdicts and ai_indirect_injection_verdicts as documented in the [AI guide](../AI_ML_AUDIT.md). Populate external_repo_sensitive_upload_rules only with DLP policies that establish completed sensitive transfers to unmanaged repositories. Do not invent a default classification. Leave the rule disabled without that signal.
5. Endpoint searches use process creation and full arguments. Literal matching can miss spacing, alternative executables, quoting or wrappers. Review command context in the secured event viewer. Never project passwords, tokens or archive passphrases into alert tables. Use one primary alert for overlapping SIEM and EDR results. Domain-wide and cross-host correlations stay SIEM-only.
6. Replay a positive, a nearby negative and threshold boundaries in each vendor console. For a count N, check N−1, N and repeats of a single ID. Confirm split accounts do not combine. Baseline a full maintenance cycle, review allowlists and record expiry. Run python attack/test_new.py and python attack/build.py --check locally. The checks do not replace vendor compilers or prove sensitivity.

## New detections

The two strengthened mappings are T1021.004 and T1114.002. The other 23 IDs were absent after reviewing legacy evidence. Select the YARA-L link for exact logic and thresholds.

| Technique | Evidence | Signal | Implementations |
|---|---|---|---|
| [T1021.001 Remote Desktop Protocol](https://attack.mitre.org/techniques/T1021/001/) | Direct | One account and IP establish remote interactive logons to four Windows hosts | [YARA-L](../google-secops-yaral/identity-saas/v20_rdp_success_fanout.yaral) |
| [T1021.004 SSH](https://attack.mitre.org/techniques/T1021/004/) | Direct | One source and account log in successfully to six SSH servers in five minutes | [YARA-L](../google-secops-yaral/vpn-remote-access/v20_ssh_success_fanout.yaral) |
| [T1114.002 Remote Email Collection](https://attack.mitre.org/techniques/T1114/002/) | Direct | One Exchange actor accesses five distinct mailboxes in fifteen minutes | [YARA-L](../google-secops-yaral/email-security/v20_exchange_multi_mailbox.yaral) |
| [T1127.001 MSBuild](https://attack.mitre.org/techniques/T1127/001/) | Partial | MSBuild references a project under a temporary Windows path | [YARA-L](../google-secops-yaral/windows-endpoint/v20_msbuild_temp_project.yaral) · [Falcon](../crowdstrike-cql/windows-endpoint/v20_msbuild_temp_project.cql) · [S1](../sentinelone-dv/windows-endpoint/v20_msbuild_temp_project.s1ql) |
| [T1218.007 Msiexec](https://attack.mitre.org/techniques/T1218/007/) | Direct | Windows Installer requests a remote MSI with reduced UI | [YARA-L](../google-secops-yaral/windows-endpoint/v20_msiexec_remote_quiet.yaral) · [Falcon](../crowdstrike-cql/windows-endpoint/v20_msiexec_remote_quiet.cql) · [S1](../sentinelone-dv/windows-endpoint/v20_msiexec_remote_quiet.s1ql) |
| [T1219.001 IDE Tunneling](https://attack.mitre.org/techniques/T1219/001/) | Direct | VS Code CLI requests persistent remote tunnel service installation | [YARA-L](../google-secops-yaral/windows-endpoint/v20_ide_tunnel_service.yaral) · [Falcon](../crowdstrike-cql/windows-endpoint/v20_ide_tunnel_service.cql) · [S1](../sentinelone-dv/windows-endpoint/v20_ide_tunnel_service.s1ql) |
| [T1484.001 Group Policy Modification](https://attack.mitre.org/techniques/T1484/001/) | Direct | A Group Policy object has a path or extension attribute modified | [YARA-L](../google-secops-yaral/identity-saas/v20_gpo_extension_change.yaral) |
| [T1485.001 Lifecycle-Triggered Deletion](https://attack.mitre.org/techniques/T1485/001/) | Partial | S3 lifecycle configuration references one-day expiration | [YARA-L](../google-secops-yaral/cloud-infrastructure/v20_s3_lifecycle_expiry.yaral) |
| [T1546.007 Netsh Helper DLL](https://attack.mitre.org/techniques/T1546/007/) | Direct | Netsh requests registration of a helper library | [YARA-L](../google-secops-yaral/windows-endpoint/v20_netsh_helper.yaral) · [Falcon](../crowdstrike-cql/windows-endpoint/v20_netsh_helper.cql) · [S1](../sentinelone-dv/windows-endpoint/v20_netsh_helper.s1ql) |
| [T1546.017 Udev Rules](https://attack.mitre.org/techniques/T1546/017/) | Partial | Linux copy references a temporary file and a udev rule directory | [YARA-L](../google-secops-yaral/linux-macos/v20_udev_rule_copy.yaral) · [Falcon](../crowdstrike-cql/linux-macos/v20_udev_rule_copy.cql) · [S1](../sentinelone-dv/linux-macos/v20_udev_rule_copy.s1ql) |
| [T1547.013 XDG Autostart Entries](https://attack.mitre.org/techniques/T1547/013/) | Partial | Linux copy references temporary storage and an XDG autostart entry | [YARA-L](../google-secops-yaral/linux-macos/v20_xdg_autostart_copy.yaral) · [Falcon](../crowdstrike-cql/linux-macos/v20_xdg_autostart_copy.cql) · [S1](../sentinelone-dv/linux-macos/v20_xdg_autostart_copy.s1ql) |
| [T1555.001 Keychain](https://attack.mitre.org/techniques/T1555/001/) | Direct | The macOS security utility requests a decrypted keychain dump | [YARA-L](../google-secops-yaral/linux-macos/v20_keychain_dump.yaral) · [Falcon](../crowdstrike-cql/linux-macos/v20_keychain_dump.cql) · [S1](../sentinelone-dv/linux-macos/v20_keychain_dump.s1ql) |
| [T1558.004 AS-REP Roasting](https://attack.mitre.org/techniques/T1558/004/) | Partial | One source requests successful Kerberos tickets without preauthentication for three accounts | [YARA-L](../google-secops-yaral/identity-saas/v20_asrep_no_preauth.yaral) |
| [T1560.001 Archive via Utility](https://attack.mitre.org/techniques/T1560/001/) | Partial | 7-Zip requests password protected archive creation involving Documents | [YARA-L](../google-secops-yaral/windows-endpoint/v20_archive_sensitive_files.yaral) · [Falcon](../crowdstrike-cql/windows-endpoint/v20_archive_sensitive_files.cql) · [S1](../sentinelone-dv/windows-endpoint/v20_archive_sensitive_files.s1ql) |
| [T1567.001 Exfiltration to Code Repository](https://attack.mitre.org/techniques/T1567/001/) | Direct | DLP confirms a completed sensitive file upload to an unmanaged code repository | [YARA-L](../google-secops-yaral/database-dlp-storage/v20_external_repo_upload.yaral) |
| [T1567.004 Exfiltration Over Webhook](https://attack.mitre.org/techniques/T1567/004/) | Partial | An allowed outbound Discord webhook POST sends at least one MiB and receives a success status | [YARA-L](../google-secops-yaral/web-proxy/v20_webhook_upload.yaral) |
| [T1578.001 Create Snapshot](https://attack.mitre.org/techniques/T1578/001/) | Partial | Azure requests writes to five distinct snapshot resources within ten minutes | [YARA-L](../google-secops-yaral/cloud-infrastructure/v20_azure_snapshot_fanout.yaral) |
| [T1578.003 Delete Cloud Instance](https://attack.mitre.org/techniques/T1578/003/) | Direct | One actor requests deletion of five distinct Compute Engine instances | [YARA-L](../google-secops-yaral/cloud-infrastructure/v20_gcp_compute_delete.yaral) |
| [T1602.002 Network Device Configuration Dump](https://attack.mitre.org/techniques/T1602/002/) | Direct | A network operator requests configurations on five devices in five minutes | [YARA-L](../google-secops-yaral/network-firewall/v20_network_config_sweep.yaral) |
| [T1619 Cloud Storage Object Discovery](https://attack.mitre.org/techniques/T1619/) | Direct | A caller requests object listings across ten S3 buckets | [YARA-L](../google-secops-yaral/cloud-infrastructure/v20_aws_bucket_listing.yaral) |
| [T1621 Multi-Factor Authentication Request Generation](https://attack.mitre.org/techniques/T1621/) | Partial | Five distinct rejected push notifications target one user in five minutes | [YARA-L](../google-secops-yaral/identity-saas/v20_mfa_push_denials.yaral) |
| [T1686.003 Windows Host Firewall](https://attack.mitre.org/techniques/T1686/003/) | Direct | Netsh requests disabling all Windows firewall profiles | [YARA-L](../google-secops-yaral/windows-endpoint/v20_firewall_all_off.yaral) · [Falcon](../crowdstrike-cql/windows-endpoint/v20_firewall_all_off.cql) · [S1](../sentinelone-dv/windows-endpoint/v20_firewall_all_off.s1ql) |
| [T1688 Safe Mode Boot](https://attack.mitre.org/techniques/T1688/) | Direct | Boot configuration requests minimal Safe Mode | [YARA-L](../google-secops-yaral/windows-endpoint/v20_safeboot_config.yaral) · [Falcon](../crowdstrike-cql/windows-endpoint/v20_safeboot_config.cql) · [S1](../sentinelone-dv/windows-endpoint/v20_safeboot_config.s1ql) |
| [T1698 Indirect Prompt Injection](https://attack.mitre.org/techniques/T1698/) | Direct | A gateway allows a positive injection finding attributed to retrieved or external content | [YARA-L](../google-secops-yaral/ai-ml-threats/v20_indirect_prompt_injection.yaral) |
| [T1699 Direct Prompt Injection](https://attack.mitre.org/techniques/T1699/) | Direct | A gateway allows a positive injection finding attributed to user input | [YARA-L](../google-secops-yaral/ai-ml-threats/v20_direct_prompt_injection.yaral) |
