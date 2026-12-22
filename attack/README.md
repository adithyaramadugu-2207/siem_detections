# Enterprise ATT&CK v20.1 audit

[Matrix](../kill-chain/coverage.csv) · [Navigator](../kill-chain/navigator.json) · [Per-family mappings](families.csv) · [Before and after tags](legacy-review.csv) · [Tactics](tactics.csv)

## Scope and counting

The review started from 309 native SIEM families, including the 64 Kill Chain Sigma definitions and 67 pairs of endpoint translations. It checked existing selections, event sources and platform scope. The [pinned MITRE STIX release](https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.1.json) supplies 706 active Enterprise attack patterns and 15 tactics. Catalog SHA-256 is 539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5. Revoked and deprecated objects are excluded. The frozen pack matrix retains the same ID, name and tactic catalog. ICS T0836 and MITRE ATLAS mappings are outside these totals.

| Review point | Direct | Partial only | Unmapped | IDs with evidence |
|---|---:|---:|---:|---:|
| Original rules after evidence review | 45 | 85 | 576 | 130 |
| With 25 additions | 61 | 92 | 553 | 153 |
| With five priority families | 62 | 96 | 548 | 158 |
| With registry, internal exploit and voice correlations | 63 | 98 | 545 | 161 |
| After the 545-ID review | 81 | 101 | 524 | 182 |

- **Direct** means the selection observes the named act or attempt. A command line indicates intent to execute. An API event can be a request. Neither guarantees success.
- **Partial** means a proxy, a vendor verdict, an ambiguous condition or only one branch matches the technique. Review the raw event. A direct family takes precedence for an exact ID.
- **Context** preserves useful monitoring without technique credit. Examples include bare IOC matches, generic policy changes, lookup services, drive letters and operational failures. The 363 families include 108 direct, 200 partial and 55 context-only. No ATT&CK ID is inferred from a filename.
- Each exact ID counts once. A child never credits its parent or siblings. Tactics overlap. Read the native rule and platform counts for each ID. EDR searches may see a subset of the original behavior. A translation cannot independently promote the SIEM family. [Pack-only counts](../kill-chain/pack-coverage.csv) and [pack layer](../kill-chain/pack-navigator.json) remain separate.

## Corrections and priorities

The review revised technique sets on 151 of 245 non-pack families and aligned tactic metadata across active mappings. Examples include Windows log clearing T1685.005, cloud log impairment T1685.002, firewall changes T1686 and Linux audit impairment T1685.004. Use the [current Stealth](https://attack.mitre.org/tactics/TA0005/) and [Defense Impairment](https://attack.mitre.org/tactics/TA0112/) tactics. A lookup of a dynamic DNS service cannot establish fast flux. The generic AI gateway signal cannot distinguish T1698 from T1699. Unmapped family notes explain the excluded evidence.

### Review of 545 unmapped IDs

[Review register](gap-review.csv) preserves every unmapped ID at commit 30b20bd. The [live matrix](../kill-chain/coverage.csv) remains authoritative for current coverage. The review prioritizes specificity, available telemetry and operational impact. These priorities are engineering decisions, independent of alert severity.

| Disposition | IDs | Decision |
|---|---:|---|
| Selected | 21 | A narrow behavior can be tested on the named platform. Eighteen direct attempts and three partial leads. |
| P1 | 137 | Prioritize enabling missing signals for credentials, persistence, lateral movement and exfiltration. |
| P2 | 230 | Require additional context, provenance or a baseline to separate routine activity. |
| P3 | 72 | Collection typically happens outside the monitored estate. Seek external intelligence. |
| Scope | 85 | Parent IDs need independent evidence. No credit inherited from children. |

Start the next collection work with T1550.002 and T1550.003 on domain controllers and destination hosts, T1055.012 on sensors exposing memory operations, then T1537 where both account owners are known. See the register for evidence requirements. These remain unmapped.

#### Enabling the new families

Run in one organization at a time. For central rules, populate STRING lists from verified local values. Confirm these [UDM fields](https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list) in sanitized samples. Some mappings require enrichment. Keep rules disabled if actor identity, success status or lists are missing. Use five-minute windows and review 30-minute suppression on busy systems.

- **Windows, Linux and macOS** require full process launch arguments and executable paths. Verify mixed case and separators. Legacy DV uses literal substrings and can miss quoting or match longer switches. The tscon search there sees console redirects without validating a numeric ID. Check the original session owner. Confirm registry changes, DLL loads and log state separately. The profile rule requires inspection of what actually reached the file.
- **AWS** requires [CloudTrail](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/aws-cloudtrail) management successes mapped to ALLOW, eventSource in target.application and stable account-qualified actors. Populate protected_ssm_instances from target instance IDs, authorized_ssm_operators and organization_movers from approved actor IDs. Enrich metadata.description with the standalone HttpTokens=optional marker only from the actual request field. Verify prior state before declaring a downgrade.
- **Kubernetes** requires successful audit responses with verb in product_event_type and ALLOW. Use the original request URI including dryRun for creates. For lists use the canonical path without parameters and cluster ID in target.resource.name. Maintain system_workload_deployers and cluster_inventory_readers per cluster. Replay three distinct resource paths, then repeat one path or split the cluster. Only the first set qualifies.
- **Active Directory** requires DC Security 4720 records with the emitting DC in principal.hostname, creator in principal.user.userid and new identity in target.user.userid. Maintain domain_controllers and domain_provisioners. Three different users qualify. Repeated events for one account do not.
- **Email** requires inbound_delivery_gateways for final delivery products and one envelope recipient per record. Test 150 distinct messages from 50 senders to one recipient. Reject 149 messages or 49 senders. Check newsletters and forwarding before escalating.

Run python attack/test_gaps.py from the root. Replay representative positive and negative records in vendor consoles before rollout. The offline tests cannot validate parser bindings or compile vendor queries.

| ID | Observation | Signal | Deployment |
|---|---|---|---|
| [T1021.008](https://attack.mitre.org/techniques/T1021/008/) | Direct | [An unapproved principal opens a Systems Manager session to a protected instance.](../google-secops-yaral/cloud-infrastructure/gap_ssm_session.yaral) | SIEM Only |
| [T1053.007](https://attack.mitre.org/techniques/T1053/007/) | Direct | [A non-deployer creates a scheduled workload in a Kubernetes system namespace.](../google-secops-yaral/containers-kubernetes/gap_kubernetes_cronjob.yaral) | SIEM Only |
| [T1136.002](https://attack.mitre.org/techniques/T1136/002/) | Direct | [A single actor creates at least three domain users outside the provisioning workflow.](../google-secops-yaral/identity-saas/gap_domain_account_burst.yaral) | SIEM Only |
| [T1197](https://attack.mitre.org/techniques/T1197/) | Direct | [BITS job notification configured to launch PowerShell.](../google-secops-yaral/windows-endpoint/gap_bits_shell_notify.yaral) | SIEM + EDR |
| [T1218.008](https://attack.mitre.org/techniques/T1218/008/) | Direct | [ODBC configuration utility requests registration of a DLL from a temporary path.](../google-secops-yaral/windows-endpoint/gap_odbc_temp_library.yaral) | SIEM + EDR |
| [T1218.013](https://attack.mitre.org/techniques/T1218/013/) | Direct | [Application virtualization injector targets a running process with a DLL.](../google-secops-yaral/windows-endpoint/gap_mavinject_library.yaral) | SIEM + EDR |
| [T1546.004](https://attack.mitre.org/techniques/T1546/004/) | Partial | [Bash command references a remote download and appends to a Bash startup file.](../google-secops-yaral/linux-macos/gap_bashrc_fetch_append.yaral) | SIEM + EDR |
| [T1546.010](https://attack.mitre.org/techniques/T1546/010/) | Direct | [Registry console sets an AppInit DLL path.](../google-secops-yaral/windows-endpoint/gap_appinit_library.yaral) | SIEM + EDR |
| [T1546.012](https://attack.mitre.org/techniques/T1546/012/) | Direct | [Registry console configures a debugger for an image launch.](../google-secops-yaral/windows-endpoint/gap_ifeo_debugger.yaral) | SIEM + EDR |
| [T1552.002](https://attack.mitre.org/techniques/T1552/002/) | Direct | [Registry console requests the Winlogon default password value.](../google-secops-yaral/windows-endpoint/gap_winlogon_password_query.yaral) | SIEM + EDR |
| [T1552.003](https://attack.mitre.org/techniques/T1552/003/) | Direct | [Search utility looks for password references in Bash history.](../google-secops-yaral/linux-macos/gap_history_password_search.yaral) | SIEM + EDR |
| [T1553.001](https://attack.mitre.org/techniques/T1553/001/) | Direct | [Extended attribute utility removes quarantine from a downloaded application.](../google-secops-yaral/linux-macos/gap_mac_quarantine_removal.yaral) | SIEM + EDR |
| [T1553.004](https://attack.mitre.org/techniques/T1553/004/) | Direct | [Certificate utility adds a temporary CER file to a root trust store.](../google-secops-yaral/windows-endpoint/gap_temp_root_certificate.yaral) | SIEM + EDR |
| [T1563.002](https://attack.mitre.org/techniques/T1563/002/) | Partial | [A numbered terminal session is redirected to the console.](../google-secops-yaral/windows-endpoint/gap_rdp_console_redirect.yaral) | SIEM + EDR |
| [T1578.005](https://attack.mitre.org/techniques/T1578/005/) | Direct | [An EC2 instance metadata configuration request permits tokenless access.](../google-secops-yaral/cloud-infrastructure/gap_instance_token_downgrade.yaral) | SIEM Only |
| [T1613](https://attack.mitre.org/techniques/T1613/) | Direct | [One unexpected principal lists pods, nodes and namespaces across a cluster in five minutes.](../google-secops-yaral/containers-kubernetes/gap_cluster_inventory.yaral) | SIEM Only |
| [T1666](https://attack.mitre.org/techniques/T1666/) | Direct | [An unexpected AWS principal moves an account between organizational units.](../google-secops-yaral/cloud-infrastructure/gap_organization_move.yaral) | SIEM Only |
| [T1667](https://attack.mitre.org/techniques/T1667/) | Partial | [A mailbox receives at least 150 distinct inbound messages from 50 senders in five minutes.](../google-secops-yaral/email-security/gap_inbound_mail_flood.yaral) | SIEM Only |
| [T1685.001](https://attack.mitre.org/techniques/T1685/001/) | Direct | [Event utility requests disabling the PowerShell Operational channel.](../google-secops-yaral/windows-endpoint/gap_disable_powershell_log.yaral) | SIEM + EDR |
| [T1685.006](https://attack.mitre.org/techniques/T1685/006/) | Direct | [File utility requests zero length for the active authentication log.](../google-secops-yaral/linux-macos/gap_truncate_auth_log.yaral) | SIEM + EDR |
| [T1690](https://attack.mitre.org/techniques/T1690/) | Direct | [Environment utility starts interactive Bash with history directed to the null device.](../google-secops-yaral/linux-macos/gap_shell_null_history.yaral) | SIEM + EDR |

### Five priority techniques

The two Windows families include Falcon LogScale and legacy SentinelOne Deep Visibility searches. Enable only one alert path per signal. Keep the three identity and network families in SecOps. Run correlations within one organization. Populate STRING reference lists with exact values observed in your [UDM events](https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list). Keep rules disabled where prerequisites are absent.

| Family | Evidence and deployment | Positive and negative replay |
|---|---|---|
| [T1055 process injection](../google-secops-yaral/windows-endpoint/script_or_office_remote_thread.yaral) · Partial | Enable [Sysmon 8](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon) with both image paths. Verify remote thread events and both roles in DV. Falcon needs InjectedThread plus both ProcessRollup2 records in the [join](https://library.humio.com/crowdstrike-query-language/functions-join.html) range. Long-lived targets and join limits can hide matches. Check start address and memory. Other injection methods remain blind. | Excel creating a thread in explorer qualifies. A process launch, handle open or reversed pair does not. |
| [T1021.006 WinRM](../google-secops-yaral/windows-endpoint/winrm_encoded_powershell_child.yaral) · Direct | Observe [WinRM provider execution](https://attack.mitre.org/detectionstrategies/DET0477/) on the destination. Confirm the provider path, WinRM Operational session and corresponding network logon before attributing a remote caller. In-process runspaces and ordinary commands are outside this selection. | Replay a direct encoded PowerShell child under wsmprovhost and change the parent to explorer. DV checks the switch only and can include short arguments. |
| [T1558.001 Golden Ticket](../google-secops-yaral/identity-saas/mdi_golden_ticket_anomaly.yaral) · Partial | Check [classic alert titles](https://learn.microsoft.com/en-us/defender-for-identity/alerts-mdi-classic) against the [Defender Identity parser](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/microsoft-defender-identity). A feed with numeric rule names or renamed XDR alerts needs title normalization. Compare TGS requests with TGT issuance and renewal across all DCs for the ticket lifetime. | Replay the nonexistent-account title. Encryption downgrade alone or a missing recent 4768 is insufficient. |
| [T1550.004 cookie replay](../google-secops-yaral/identity-saas/cookie_session_device_conflict.yaral) · Partial | List only authenticated web access products in cookie_session_sources. Map a stable pseudonym of the accepted cookie to network.session_id. Never ingest raw cookies. Require one verified asset ID and one trusted client IP per request. Exclude placeholder IDs, proxy chains and shared devices. Same-device or same-NAT reuse can escape detection. | Use two accepted requests with the same provider, user, application and cookie within five minutes on distinct devices and IPs. Change just the cookie or keep the device fixed to suppress. |
| [T1041 exfiltration over C2](../google-secops-yaral/network-firewall/c2_flow_large_egress.yaral) · Partial | Use disjoint c2_sensor_products and egress_flow_products. Restrict confirmed_c2_rules to established channel verdicts, excluding blocks and reputation hits. Normalize a shared unique flow ID into network.session_id and align client, destination and port across NAT. Independent sensor counters cannot serve as a join key. Confirm content with DLP. Small transfers and split records can escape detection. | Within 15 minutes pair a verdict with an allowed outbound summary of 10 MiB. Reject one byte less, a different flow or a blocked transfer. |

Run python attack/test_priority.py for offline selection and export checks. Repeat the examples in each platform with sanitized events before enabling alerts.

### Registry reads, internal exploitation and voice phishing

**[LSA Secrets T1003.004](https://attack.mitre.org/techniques/T1003/004/) · Direct attempt**
The [SecOps rule](../google-secops-yaral/windows-endpoint/lsa_secrets_registry_query.yaral) and both EDR searches look for [registry queries](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/reg-query) of current or old secret values or recursive enumeration of the Secrets root. Replay a recursive query event and a nearby nonrecursive root listing. Only the first should alert. Legacy DV uses substring filters and can overmatch longer switches or key names. Inspect the process token and audited key reads before declaring credential exposure. Native API reads, memory access and offline hive parsing are outside this selection.

**[Remote services T1210](https://attack.mitre.org/techniques/T1210/) · Partial**
The [internal IIS correlation](../google-secops-yaral/network-firewall/internal_iis_exploit_then_shell.yaral) requires an allowed IDS alert followed within five minutes by a direct shell child of the destination IIS worker. Populate STRING lists internal_ids_products with trusted sensors, iis_exploit_signatures with specific remote execution signatures for IIS-hosted services and managed_internal_hosts with canonical internal hostnames. Exclude scans and generic web alerts. Resolve both endpoints at event time, including the actual backend behind a proxy. Replay an allowed signature and matching process pair. Repeat with a blocked request, different server or reversed order. None of those controls should match. Validate causality with IIS request logs. Non-IIS services and in-process exploitation remain blind.

**[Spearphishing Voice T1566.004](https://attack.mitre.org/techniques/T1566/004/) · Partial**
The [call correlation](../google-secops-yaral/identity-saas/suspicious_voice_call_then_quick_assist.yaral) covers [support impersonation involving Quick Assist](https://www.microsoft.com/en-us/security/blog/2024/05/15/threat-actors-misusing-quick-assist-in-social-engineering-attacks-leading-to-ransomware/). Configure STRING lists voice_security_products for trusted providers, answered_external_voice_events for connected inbound external voice calls only and voice_impersonation_verdicts for specific impersonation findings. Normalize the answered timestamp, verdict and recipient onto one USER_COMMUNICATION record. Match the recipient and Windows actor using the same unique directory ID. No recording or phone number is needed. Replay a flagged call followed by Quick Assist within 15 minutes. A missed call, another user or an earlier launch should fail. Check session records and confirm the support request independently. Unmonitored calls and other remote tools remain blind.

Both correlations require centralized feeds. A standalone shell or assistance tool launch lacks the preceding evidence. Scope lists and joins to one organization, synchronize clocks and leave either rule disabled until its fields are verified. Run python attack/test_priority.py offline and replay the controls in each applicable console.

### Remaining gaps

| Priority | Gap | Next evidence required |
|---|---|---|
| High | LSA Secrets beyond registry queries | Audit protected object reads and memory operations with process and token context. |
| High | Exploitation outside IIS | Correlate protocol-specific verdicts with service activity on the destination. |
| Medium | Voice phishing outside Quick Assist | Link verified calls to help desk identity resets or other remote support sessions. |
| Structural | External preparation T1587.001 and passive research T1593.003 | Enterprise sensors rarely observe adversary infrastructure. Use external reporting without assuming the absence of activity. |

All 15 tactics have some signal. Reconnaissance and Resource Development have no direct coverage. Stealth has 132 uncredited IDs and lateral movement has 13. Select work using affected assets and available sensors, not ID count alone. The coverage matrix is an inventory, not a measured detection probability.

## Deployment

1. Validate the named fields in the exact parser version before enabling a rule. Single-event rules group for five minutes and use 30-minute suppression. Distinct-count rules require stable nonempty grouping keys, event IDs and consistent original timestamps. Maintain organization boundaries.
2. For Windows audit, map the [4768](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4768) PreAuthType, [4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) LogonType and [5136](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136) class and attribute into the stated description format. Enable DC and object auditing. Validate the target user and server fields, excluding collectors. Check SSH application and actor mapping. [Okta Classic push denial](https://developer.okta.com/docs/reference/api/event-types/) differs from Identity Engine events. MailItemsAccessed counts distinct mailbox owners, not individual messages.
3. Confirm CloudTrail S3 data events, bucket-only normalization for listings, and the ExpirationDays enrichment from enabled S3 lifecycle rules. Check Azure snapshot write versus create and GCP deletion retries. Enable AAA command accounting. The webhook rule needs inspected URL paths, response status and upload size. Redact tokens at ingestion.
4. Use STRING lists ai_gateway_products, ai_direct_injection_verdicts and ai_indirect_injection_verdicts as documented in the [AI guide](../AI_ML_AUDIT.md). Populate external_repo_sensitive_upload_rules only with DLP policies that establish completed sensitive transfers to unmanaged repositories. Do not invent a default classification. Leave the rule disabled without that signal.
5. Most endpoint searches use process creation and full arguments. Literal matching can miss spacing, alternative executables, quoting or wrappers. Review command context in the secured event viewer. Never project passwords, tokens or archive passphrases into alert tables. Use one primary alert for overlapping SIEM and EDR results. Domain-wide and cross-host correlations stay SIEM-only.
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
