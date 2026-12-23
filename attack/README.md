# Enterprise ATT&CK v20.1 audit

[Matrix](../kill-chain/coverage.csv) · [Navigator](../kill-chain/navigator.json) · [Per-family mappings](families.csv) · [Before and after tags](legacy-review.csv) · [Tactics](tactics.csv)

[Repository index](../README.md#complete-rule-index) · [Deployment](#deployment) · [Remaining gaps](#remaining-gaps) · [Review history](#review-history)

## Current coverage

**319 of 706 active Enterprise IDs** have evidence across 544 detection families. Of those IDs, 131 have direct evidence and 188 have partial evidence only. The 387 unmapped IDs comprise 230 P2, 72 P3 and 85 parents. All P1 IDs now have at least one mapping. Check the [specialized collection requirements](#review-of-3-p1-gaps) before counting the last three as operational.

- **Direct** means the selection observes the named act or attempt. A command line indicates intent to execute. An API event can be a request. Neither guarantees success.
- **Partial** means a proxy, a vendor verdict, an ambiguous condition or only one branch matches the technique. Review the raw event. A direct family takes precedence for an exact ID.
- **Context** preserves useful monitoring without technique credit. Examples include bare IOC matches, generic policy changes, lookup services, drive letters and operational failures. The 544 families include 157 direct, 297 partial and 90 context-only. No ATT&CK ID is inferred from a filename.
- Each exact ID counts once. A child never credits its parent or siblings. Tactics overlap. Read the native rule and platform counts for each ID. EDR searches may see a subset of the original behavior. A translation cannot independently promote the SIEM family. [Pack-only counts](../kill-chain/pack-coverage.csv) and [pack layer](../kill-chain/pack-navigator.json) remain separate.

## Deployment

1. Validate the named fields in the exact parser version before enabling a rule. Check each rule’s match window and suppression settings. Distinct-count rules require stable nonempty grouping keys, event IDs and consistent original timestamps. Maintain organization boundaries.
2. For Windows audit, map the [4768](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4768) PreAuthType, [4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) LogonType and [5136](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136) class and attribute into the stated description format. Enable DC and object auditing. Validate the target user and server fields, excluding collectors. Check SSH application and actor mapping. [Okta Classic push denial](https://developer.okta.com/docs/reference/api/event-types/) differs from Identity Engine events. MailItemsAccessed counts distinct mailbox owners, not individual messages.
3. Confirm CloudTrail S3 data events, bucket-only normalization for listings, and the ExpirationDays enrichment from enabled S3 lifecycle rules. Check Azure snapshot write versus create and GCP deletion retries. Enable AAA command accounting. The webhook rule needs inspected URL paths, response status and upload size. Redact tokens at ingestion.
4. Use STRING lists ai_gateway_products, ai_direct_injection_verdicts and ai_indirect_injection_verdicts as documented in the [AI guide](../AI_ML_AUDIT.md). Populate external_repo_sensitive_upload_rules only with DLP policies that establish completed sensitive transfers to unmanaged repositories. Do not invent a default classification. Leave the rule disabled without that signal.
5. Most endpoint searches use process creation and full arguments. Literal matching can miss spacing, alternative executables, quoting or wrappers. Review command context in the secured event viewer. Never project passwords, tokens or archive passphrases into alert tables. Use one primary alert for overlapping SIEM and EDR results. Domain-wide and cross-host correlations stay SIEM-only.
6. Replay a positive, a nearby negative and threshold boundaries in each vendor console. For a count N, check N−1, N and repeats of a single ID. Confirm split accounts do not combine. Baseline a full maintenance cycle, review allowlists and record expiry. Run the [offline checks](../README.md#offline-validation) locally. The checks do not replace vendor compilers or prove sensitivity.

## Remaining gaps

| Investigation priority | Gap | Next evidence required |
|---|---|---|
| High | LSA Secrets beyond registry queries | Audit protected object reads and memory operations with process and token context. |
| High | Exploitation outside IIS | Correlate protocol-specific verdicts with service activity on the destination. |
| Medium | Voice phishing outside Quick Assist | Link verified calls to help desk identity resets or other remote support sessions. |
| Structural | External preparation T1587.001 and passive research T1593.003 | Enterprise sensors rarely observe adversary infrastructure. Use external reporting without assuming the absence of activity. |

All 15 tactics have some signal. Reconnaissance and Resource Development have no direct coverage. Stealth has 99 uncredited IDs and lateral movement has 6. Select work using affected assets and available sensors, not ID count alone. The coverage matrix is an inventory, not a measured detection probability.

## Scope and counting

The review started from 309 native SIEM families, including the 64 Kill Chain Sigma definitions and 67 pairs of endpoint translations. It checked existing selections, event sources and platform scope. The [pinned MITRE STIX release](https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.1.json) supplies 706 active Enterprise attack patterns and 15 tactics. Catalog SHA-256 is 539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5. Revoked and deprecated objects are excluded. The frozen pack matrix retains the same ID, name and tactic catalog. ICS T0836 and MITRE ATLAS mappings are outside these totals.

## Review history

Each row is a snapshot at the end of that review. Follow the review links for the decision registers, rules and data requirements. Earlier gap counts and priorities refer to the corresponding snapshot. Use the [current matrix](../kill-chain/coverage.csv) for present coverage.

| Review point | Direct | Partial only | Unmapped | IDs with evidence |
|---|---:|---:|---:|---:|
| Original rules after evidence review | 45 | 85 | 576 | 130 |
| [With 25 additions](#new-detections) | 61 | 92 | 553 | 153 |
| [With five priority families](#five-priority-techniques) | 62 | 96 | 548 | 158 |
| [With registry, internal exploit and voice correlations](#registry-reads-internal-exploitation-and-voice-phishing) | 63 | 98 | 545 | 161 |
| [After the 545-ID review](#review-of-545-unmapped-ids) | 81 | 101 | 524 | 182 |
| [After the P1 review](#p1-review) | 95 | 109 | 502 | 204 |
| [After the P1 follow-up](#p1-follow-up) | 109 | 115 | 482 | 224 |
| [After the 95-ID review](#review-of-95-p1-gaps) | 122 | 123 | 461 | 245 |
| [After the 74-ID review](#review-of-74-p1-gaps) | 128 | 132 | 446 | 260 |
| [After the 59-ID review](#review-of-59-p1-gaps) | 129 | 140 | 437 | 269 |
| [After the 50-ID review](#review-of-50-p1-gaps) | 130 | 146 | 430 | 276 |
| [After the 43-ID review](#review-of-43-p1-gaps) | 131 | 151 | 424 | 282 |
| [After the 37-ID review](#review-of-37-p1-gaps) | 131 | 155 | 420 | 286 |
| [After the 33-ID review](#review-of-33-p1-gaps) | 131 | 159 | 416 | 290 |
| [After the 29-ID review](#review-of-29-p1-gaps) | 131 | 164 | 411 | 295 |
| [After the 24-ID review](#review-of-24-p1-gaps) | 131 | 168 | 407 | 299 |
| [After the 20-ID review](#review-of-20-p1-gaps) | 131 | 171 | 404 | 302 |
| [After the 17-ID review](#review-of-17-p1-gaps) | 131 | 173 | 402 | 304 |
| [After the 15-ID review](#review-of-15-p1-gaps) | 131 | 175 | 400 | 306 |
| [After the 13-ID review](#review-of-13-p1-gaps) | 131 | 177 | 398 | 308 |
| [After the 11-ID review](#review-of-11-p1-gaps) | 131 | 179 | 396 | 310 |
| [After the 9-ID review](#review-of-9-p1-gaps) | 131 | 181 | 394 | 312 |
| [After the 7-ID review](#review-of-7-p1-gaps) | 131 | 183 | 392 | 314 |
| [After the 5-ID review](#review-of-5-p1-gaps) | 131 | 185 | 390 | 316 |
| [After the 3-ID review](#review-of-3-p1-gaps) | 131 | 188 | 387 | 319 |

## Corrections and priorities

The review revised technique sets on 151 of 245 non-pack families and aligned tactic metadata across active mappings. Examples include Windows log clearing T1685.005, cloud log impairment T1685.002, firewall changes T1686 and Linux audit impairment T1685.004. Use the [current Stealth](https://attack.mitre.org/tactics/TA0005/) and [Defense Impairment](https://attack.mitre.org/tactics/TA0112/) tactics. A lookup of a dynamic DNS service cannot establish fast flux. The generic AI gateway signal cannot distinguish T1698 from T1699. Unmapped family notes explain the excluded evidence.

### Review of 3 P1 gaps

The [register](p1-3.csv) covers the last three P1 IDs open at c76efe7. The remaining 387 unmapped IDs comprise 230 P2, 72 P3 and 85 parents. All three new leads are conditional. The repository supplies correlation rules only. It does not install collectors or populate reference lists.

Keep these rules disabled until the required data has been verified. Use tenant-scoped STRING lists, unique canonical hostnames and synchronized event times. Reject placeholder values. Use process instance keys rather than recycled PIDs. The joins require independent telemetry unavailable in standalone process searches.

- **Linux VDSO**. Restrict linux_trace_sensors and successful_ptrace_poke_operations to confirmed writes. Resolve the address to the live victim mapping at syscall time before labeling target.resource.name as [vdso]. Use memory_integrity_collectors and vdso_executable_snapshots for an independent capture of that mapping's executable bytes. Map the snapshot digest to target.file.sha256. Use the same target process instance key on both records. Separately scope trusted_vdso_hashes by verified kernel build and ABI with consistent byte ranges and lowercase SHA-256. Suppress unknown builds until baselined. A write and mismatch do not prove execution. Test a trusted digest, another victim and a read-only trace.
- **Browser**. Map verified signed-in activity from browser_session_collectors and authenticated_browser_activity to the exact browser process GUID, opaque non-secret session ID and protected_browser_apps entry. Normalize Sysmon event 8 from sysmon_enriched_products with source image as principal and TargetProcessGuid as target process key. Do not infer a session from host or user alone. Test a different GUID and a normal signed helper outside temporary storage. Session closure and browser process isolation can affect attribution.
- **Security UI**. Restrict defender_active_required_hosts to machines requiring active Defender. Use defender_runtime_probes and defender_inactive_readings for independent disabled-state samples, preferably five minutes apart. Use desktop_state_collectors and defender_ui_protected_readings for an observed healthy Defender display on the same device. A backend health response cannot substitute for UI evidence. Store categorical observations only. Verify against service recovery, passive mode and maintenance. Test one disabled sample or an unrelated host. Two readings do not establish continuous downtime or deliberate spoofing.

Run python attack/test_p1_3.py for static checks. Replay sanitized records in SecOps. Strict second-level ordering excludes simultaneous events.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1055.014](https://attack.mitre.org/techniques/T1055/014/) | Partial | [A successful ptrace write into a Linux VDSO precedes an unexpected executable mapping digest in the same process.](../google-secops-yaral/endpoint-alerts/review_vdso_write_integrity.yaral) | SIEM Only |
| [T1185](https://attack.mitre.org/techniques/T1185/) | Partial | [A temporary executable creates a remote thread in a browser with a recently active authenticated session.](../google-secops-yaral/endpoint-alerts/review_browser_thread_session.yaral) | SIEM Only |
| [T1685.003](https://attack.mitre.org/techniques/T1685/003/) | Partial | [An observed Defender healthy display conflicts with independent disabled protection readings before and after it.](../google-secops-yaral/endpoint-alerts/review_defender_ui_conflict.yaral) | SIEM Only |

### Review of 5 P1 gaps

The [register](p1-5.csv) covers all five P1 gaps at 7ad8a14. The 390 IDs then comprised 3 P1, 230 P2, 72 P3 and 85 parents. Both new rules require tenant-scoped STRING lists and enriched central records. Leave disabled until the following evidence is available.

- **Google Workspace**. [MITRE](https://attack.mitre.org/techniques/T1697/) includes generating an application password on a compromised account. Map identity_incident_sources and confirmed_account_compromises to independently confirmed incidents timestamped at compromise onset. Compare successive complete [Directory ASP inventories](https://developers.google.com/workspace/admin/directory/reference/rest/v1/asps) by user and codeId. Only emit new_used_asp_events from workspace_asp_collectors for a new codeId with creationTime after the baseline and nonzero lastTimeUsed at or after creation. Use creationTime as event time, codeId as target.resource.name and the same immutable target.user.userid on both feeds. Never collect the secret. Exclude initial snapshots and existing credentials. Late ingestion may require historical replay. Same-second creation and events outside 24 hours are missed.
- **SSH**. Populate ssh_channel_auditors and accepted_ssh_mux_sessions only from verified successful session opens over an existing [ControlMaster](https://man.openbsd.org/ssh_config#ControlMaster). Join the local socket instance and master process start key to the authenticated connection. Map the original caller login identity to principal.user.userid and the master owner to target.user.userid using the same identity namespace. Populate protected_ssh_master_owners with reviewed identities. Use the master connection ID as network.session_id. Reject unknown IDs. Connection attempts and ordinary SSH logs alone are insufficient. Same-user theft is invisible.

Run python attack/test_p1_5.py and replay sanitized controls including first snapshots, denied channels and same-owner sessions. Neither rule proves unauthorized use. At that stage the remaining gaps required kernel-specific memory verification (T1055.014), authenticated browser manipulation (T1185) and independent UI versus protection state comparison (T1685.003).

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1563.001](https://attack.mitre.org/techniques/T1563/001/) | Partial | [A different login identity opens a new channel through an active SSH master owned by a protected account.](../google-secops-yaral/endpoint-alerts/review_ssh_cross_user_channel.yaral) | SIEM Only |
| [T1697](https://attack.mitre.org/techniques/T1697/) | Partial | [A newly created Google Workspace application password shows use after a confirmed account compromise.](../google-secops-yaral/identity-saas/review_compromised_account_asp.yaral) | SIEM Only |

### Review of 7 P1 gaps

The [register](p1-7.csv) covers the seven P1 gaps at 08a37a0. The 392 IDs then included 5 P1, 230 P2, 72 P3 and 85 parents. Keep both central rules disabled until the required enrichment is verified. Use tenant-specific STRING lists and reject placeholder IDs and hashes.

- **Outlook forms**. Restrict outlook_form_auditors and committed_form_publications to successful form publication records. Map mailbox ID to target.user.userid and form ID to target.resource.name. A separate decoder must identify a process launch in an event handler and map its finding to security_result.rule_name using form_handler_process_actions. Map the exact published definition SHA-256 to target.file.sha256 and maintain approved_form_hashes from reviewed releases. Test a script-free form and approved digest as controls. Publication alone cannot establish client execution.
- **Autonomous defenses**. Use defense_input_scanners and indirect_injection_findings for explicit detections on allowed input. Use defense_workflow_auditors, terminal_required_check_omissions and autonomous_defense_apps for an independent final audit of mandatory checks skipped after retries, excluding policy exceptions. Both feeds need the same unique run ID in target.resource.name and lowercase input SHA-256 in target.file.sha256. A blocked artifact, different run or completed check should fail. Same-second and delayed audits beyond 30 minutes are blind spots. Investigate outages before attributing causality.

Run python attack/test_p1_7.py and replay sanitized controls in SecOps. Remaining blockers include kernel memory provenance for T1055.014, authenticated browser state for T1185, cross-user control socket attribution for T1563.001, independent UI and engine comparison for T1685.003 and verified extraction of an existing application password for T1697.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1137.003](https://attack.mitre.org/techniques/T1137/003/) | Partial | [A committed Outlook custom form contains a decoded event handler with a process launch action outside the approved form inventory.](../google-secops-yaral/email-security/review_scripted_outlook_form.yaral) | SIEM Only |
| [T1685.007](https://attack.mitre.org/techniques/T1685/007/) | Partial | [An automation audit records a missing mandatory defense after a security agent processed an artifact flagged for indirect prompt injection.](../google-secops-yaral/ai-ml-threats/review_injection_defense_omission.yaral) | SIEM Only |

### Review of 9 P1 gaps

The [review register](p1-9.csv) covers all P1 gaps at fa444a5. The 394 IDs then comprised 7 P1, 230 P2, 72 P3 and 85 parents. VDSO changes require runtime memory evidence. For Outlook forms, SSH and browser sessions, verify the trigger or session owner. UI changes, autonomous protection loss and app password theft still require independent confirmation.

Both rules depend on central release inventories unavailable to standalone endpoint searches. Use tenant and release scoped STRING lists with verified lowercase SHA-256 hashes. Reject placeholder hashes and disable these rules if lists are stale or empty.

- **macOS**. Restrict mac_image_sensors and confirmed_dylib_loads to verified image loads. File opens alone are insufficient. Map the loader to principal.process.file and the module to target.file. Populate tracked_libcrypto_consumers with builds that resolve libcrypto by search path and approved_libcrypto_hashes with their approved dependencies. Check the actual dyld lookup sequence and exclude authorized development builds.
- **Windows**. Populate tracked_system_net_callers with parent builds verified to request net.exe by bare name and approved_system_net_hashes with the expected system binaries. Preserve the original command line and actual child path and hash. Join parent hashes by process instance. Verify search order independently because the command line can differ from the image requested.

Run python attack/test_p1_9.py. Replay sanitized events with approved and unknown hashes, expected and temporary paths, and a fully qualified Windows invocation. Other dependency names and paths remain blind spots.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1574.004](https://attack.mitre.org/techniques/T1574/004/) | Partial | [A tracked macOS application loads an unapproved libcrypto dylib from shared or temporary storage.](../google-secops-yaral/endpoint-alerts/review_unexpected_dylib_resolution.yaral) | SIEM Only |
| [T1574.008](https://attack.mitre.org/techniques/T1574/008/) | Partial | [A tracked Windows parent starts a bare net.exe command resolved to an unapproved public or temporary executable.](../google-secops-yaral/endpoint-alerts/review_unexpected_net_resolution.yaral) | SIEM Only |

### Review of 11 P1 gaps

The [register](p1-11.csv) covers all 11 P1 gaps at 882e035. The 396 IDs then comprised 9 P1, 230 P2, 72 P3 and 85 parents. The two new rules provide partial evidence of weak file permissions. Confirm the writer's actual access path and the prior owner before escalation.

- Scope each deployment to one tenant and software inventory. Populate protected_binary_fim_products and confirmed_low_privilege_writes with trusted file integrity feeds and event codes that independently establish successful writes by non-elevated tokens. A username alone is insufficient. Reject placeholder hashes, ambiguous hosts and unverified privilege data.
- Maintain tracked_service_executables from existing service configurations and tracked_installer_executables from manifest-listed installer helpers. Populate approved_service_digests and approved_installer_digests from signed release inventories. Use STRING lists, identical canonical paths and lowercase post-write and execution SHA-256 values. Scope lists by deployment group. A globally approved digest could conceal substitution.
- Map the writer SID to principal.user.userid on the change and the child SID to target.user.userid on launch. Verify the process feed records parent paths and child hashes. Both rules need centralized inventory and privilege enrichment beyond standalone endpoint searches. Leave disabled where enrichment is unavailable.
- Replay sanitized records with the same host, path and hash followed by a SYSTEM launch within 30 minutes. Test mismatched hashes, approved upgrades, reversed order and non-SYSTEM launches as negatives. Same-second events, delayed starts, other service accounts and indirect parent chains are blind spots. Verify the parent signature and check maintenance history.

Run python attack/test_p1_11.py for offline checks.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1574.005](https://attack.mitre.org/techniques/T1574/005/) | Partial | [A low-privilege change to a tracked installer executable precedes a matching SYSTEM launch by msiexec.exe.](../google-secops-yaral/endpoint-alerts/review_privileged_installer_replacement.yaral) | SIEM Only |
| [T1574.010](https://attack.mitre.org/techniques/T1574/010/) | Partial | [A low-privilege change to a tracked service executable precedes a matching SYSTEM launch by services.exe.](../google-secops-yaral/endpoint-alerts/review_privileged_service_replacement.yaral) | SIEM Only |

### Review of 13 P1 gaps

The [register](p1-13.csv) reviews all P1 gaps at 7c4b973. The 398 IDs then comprised 11 P1, 230 P2, 72 P3 and 85 parents. Both leads depend on central enrichment beyond standalone endpoint searches. Keep them disabled until the following data contracts and tenant-scoped STRING lists have been validated.

- **Entra**. Join [risk detections](https://learn.microsoft.com/en-us/graph/api/resources/riskdetection?view=graph-rest-1.0) to successful sign-ins by tenant, request ID and immutable user ID. Handle delayed detections and discard ambiguous joins. Emit USER_LOGIN with ALLOW, the riskEventType in product_event_type, request ID in product_log_id and user ID in target.user.userid. Populate entra_enriched_products with the trusted feed and entra_successful_otp_steps with exact rule_name labels derived only from successful interactive SMS or OATH second-factor steps. Exclude satisfied-by-claim and push-only records. Investigate session issuance independently. This does not prove capture of the code.
- **DLL**. Enable targeted [Sysmon event 7](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) collection. Join event 1 by host and ProcessGuid to supply principal.process.file.sha256. Map ImageLoaded and its digest to target.file. Populate sysmon_enriched_products with verified products, system_version_dll_loaders with executable hashes independently known to require the system library and approved_version_dll_hashes with approved module digests across supported builds. Normalize hashes to lowercase, reject placeholders and monitor inventory freshness. A mismatched library requires investigation of legitimate packaging and actual resolution order.

Run python attack/test_p1_13.py. Replay sanitized records and verify that approved hashes, unrelated paths, other risk events and mismatched request IDs do not alert.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1111](https://attack.mitre.org/techniques/T1111/) | Partial | [Entra flags an attacker in the middle on a successful sign-in with a fresh one-time code challenge.](../google-secops-yaral/identity-saas/review_entra_aitm_otp.yaral) | SIEM Only |
| [T1574.001](https://attack.mitre.org/techniques/T1574/001/) | Partial | [An inventoried loader uses an unapproved version.dll from a public or temporary directory.](../google-secops-yaral/endpoint-alerts/review_unexpected_version_library.yaral) | SIEM Only |

### Review of 15 P1 gaps

The [register](p1-15.csv) reviews all 15 P1 gaps at c24483a. The 400 IDs then included 13 P1, 230 P2, 72 P3 and 85 parents. Both new rules prioritize existing vendor findings. Neither independently detects forgery or memory modification.

- Map only trusted Defender for Identity alerts. Populate the tenant-specific STRING lists mdi_alert_products and mdi_alert_types from verified product and event values. Use the exact English title in security_result.rule_name and stable source alert ID in metadata.product_log_id. Deduplicate downstream by that ID.
- Resolve the affected DC or destination service host to target.hostname. Maintain normalized FQDNs in mdi_domain_controllers and mdi_sensitive_services respectively. Reject records with only a reporting sensor or client address. Missing enrichment or renamed titles will suppress matches.
- Check [classic alert availability](https://learn.microsoft.com/en-us/defender-for-identity/alerts-mdi-classic) before enabling the skeleton key selection. Verify authentication integrity independently. For the [XDR AP-REQ finding](https://learn.microsoft.com/en-us/defender-for-identity/alerts-xdr), investigate ticket acceptance and issuance across all relevant realms. Incomplete KDC logs cannot establish forgery.

Run python attack/test_p1_15.py. Replay sanitized alerts with matching and unrelated assets. Generic downgrade events and AS-REQ findings should fail. No Falcon or SentinelOne process translation can reproduce these centralized findings.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1556.001](https://attack.mitre.org/techniques/T1556/001/) | Partial | [Defender for Identity reports a suspected skeleton key downgrade on an inventoried domain controller.](../google-secops-yaral/identity-saas/review_mdi_dc_skeleton_key.yaral) | SIEM Only |
| [T1558.002](https://attack.mitre.org/techniques/T1558/002/) | Partial | [Defender for Identity flags a suspicious application ticket presentation to a sensitive service host.](../google-secops-yaral/identity-saas/review_mdi_sensitive_ap_req.yaral) | SIEM Only |

### Review of 17 P1 gaps

The [decision register](p1-17.csv) covers the 17 P1 gaps at 0ffe4ae. The 402 IDs then comprised 15 P1, 230 P2, 72 P3 and 85 parents.

- **Windows** requires inline PowerShell arguments. Check memory telemetry for an altered thread local storage callback and execution during initialization. Source inspection can match. Ordinary PE parsing without a remote write should fail. Encoded commands and scripts on disk are blind spots.
- **Kubernetes** requires process creation visibility inside Linux containers, including full curl arguments and node identity. API audit events alone are insufficient. Verify the actual file, workload identity, network destination and response. The selection tests separate substrings and cannot prove delivery. Normal bearer header use should fail. Legacy DV requires literal spacing. Other mount paths and clients are blind spots.

Run python attack/test_p1_17.py and replay sanitized records in each console. Never include live tokens.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1055.005](https://attack.mitre.org/techniques/T1055/005/) | Partial | [PowerShell references a TLS callback directory alongside remote memory writes and thread resumption.](../google-secops-yaral/windows-endpoint/review_tls_callback_write.yaral) | SIEM + EDR |
| [T1528](https://attack.mitre.org/techniques/T1528/) | Partial | [Curl arguments reference a mounted Kubernetes service account token as binary request data.](../google-secops-yaral/containers-kubernetes/review_mounted_token_upload.yaral) | SIEM + EDR |

### Review of 20 P1 gaps

The [register](p1-20.csv) reviews the 20 P1 IDs open at 8efa1e5. The 404 IDs then included 17 P1, 230 P2, 72 P3 and 85 parents.

All three leads require full Windows PowerShell process arguments. API names in source text may match without execution. Encoded input, scripts on disk, numeric constants and compiled tools can escape these selections. Check approved interop tests and source scans. Confirm a mapped PE at the remote thread start, a changed extra window slot in the shell, or a foreign callback executed by the list owner respectively. Routine window styling or sorting alone should fail. Run python attack/test_p1_20.py and replay controls in each console.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1055.002](https://attack.mitre.org/techniques/T1055/002/) | Partial | [PowerShell references PE header handling alongside remote memory and thread operations.](../google-secops-yaral/windows-endpoint/review_pe_image_markers.yaral) | SIEM + EDR |
| [T1055.011](https://attack.mitre.org/techniques/T1055/011/) | Partial | [PowerShell references taskbar window pointer access together with a remote memory write.](../google-secops-yaral/windows-endpoint/review_window_extra_markers.yaral) | SIEM + EDR |
| [T1055.015](https://attack.mitre.org/techniques/T1055/015/) | Partial | [PowerShell references list view sorting messages alongside remote memory writing.](../google-secops-yaral/windows-endpoint/review_list_callback_markers.yaral) | SIEM + EDR |

### Review of 24 P1 gaps

The [decision register](p1-24.csv) tracks the 24 outstanding P1 IDs at 1c31d88. The 407 IDs then comprised 20 P1, 230 P2, 72 P3 and 85 parents. Prioritize service file write attribution, actual loader resolution and protected session access telemetry for follow-up.

All four selections require process creation with full target image and command line. They match terms in one record without enforcing execution order. Test against packaging systems, interop tests and source scanners before alerting. Limit exclusions to verified workflows and hosts. Legacy DV matches literal spaces. Quoted arguments, different switches, truncated commands, scripts on disk and encoded input may evade these narrow selections.

| Lead | Confirm before escalation | Negative control |
|---|---|---|
| Windows service ImagePath | Verify an existing service key, the writer's effective rights, a successful value change and subsequent service launch. Admin changes alone cannot establish weak permissions. | Query without a write or change to a system directory |
| macOS dependency rewrite | Check the [old and new arguments](https://www.manpagez.com/man/1/install_name_tool/), compare installed load commands and signature with a trusted release and inspect the loaded file. This does not establish search order hijacking. | Rewrite away from temporary storage |
| Process doppelgänging | Link the rolled-back transaction to the image section and resulting process. Inline API names alone can occur in test source. | Transaction handling without native process creation |
| KernelCallbackTable | Confirm a modified callback in the target process and execution at the new address. | Ordinary GUI messaging without remote writes |

Run python attack/test_p1_24.py and replay sanitized positive and negative process events in each console.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1055.013](https://attack.mitre.org/techniques/T1055/013/) | Partial | [PowerShell references transacted file access, section creation, rollback and native process creation together.](../google-secops-yaral/windows-endpoint/review_transaction_section_markers.yaral) | SIEM + EDR |
| [T1554](https://attack.mitre.org/techniques/T1554/) | Partial | [An installed macOS application is referenced in a dependency rewrite from an rpath library to temporary storage.](../google-secops-yaral/linux-macos/review_app_dependency_rewrite.yaral) | SIEM + EDR |
| [T1574.011](https://attack.mitre.org/techniques/T1574/011/) | Partial | [Registry utility arguments reference a service ImagePath update and a public profile executable.](../google-secops-yaral/windows-endpoint/review_service_public_image.yaral) | SIEM + EDR |
| [T1574.013](https://attack.mitre.org/techniques/T1574/013/) | Partial | [PowerShell references a kernel callback table, remote memory writing and window messaging together.](../google-secops-yaral/windows-endpoint/review_gui_callback_markers.yaral) | SIEM + EDR |

### Review of 29 P1 gaps

The [register](p1-29.csv) covers every P1 gap open at 14e6c67. The 411 IDs then comprised 24 P1, 230 P2, 72 P3 and 85 parents. For follow-up, prioritize module load provenance for DLL and dylib hijacking, effective write permissions for service changes and independent issuance records for service tickets.

All five rules require Windows process creation with the full target image and original arguments. Each matches co-occurring strings within one event. Quoted examples, source scans and interop tests may trigger these rules. The four PowerShell rules require inline static call syntax. Encoded commands, scripts on disk, alternate shells and truncated arguments can escape detection. Protect command-line logs and avoid copying credentials into cases.

| Lead | Evidence to confirm | Negative control |
|---|---|---|
| Thread hijacking | Link the changed instruction pointer and resume event to an existing thread in the target process. Distinguish newly created suspended threads. | Debugger inspection without a context change |
| Native API | Verify native calls and the thread start address against executable memory mappings. | Allocation without native thread creation |
| Existing token | Compare source process identity and effective thread SID after impersonation. | Token inspection without impersonation |
| New token | Correlate a new type 9 logon and outbound identity with the caller. The local SID may stay unchanged. | Ordinary credential validation |
| LSA package | Inspect the actual Security Packages value, module signer and LSASS load history. Check platform protection policies. | Registry query or approved system directory DLL |

Run python attack/test_p1_29.py for offline selector tests. Replay sanitized process records in each console. Legacy DV uses literal whitespace. The rules do not prove that any call succeeded or that a module loaded.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1055.003](https://attack.mitre.org/techniques/T1055/003/) | Partial | [PowerShell references a thread context change with suspension, remote memory writing and resumption.](../google-secops-yaral/windows-endpoint/review_thread_context_change.yaral) | SIEM + EDR |
| [T1106](https://attack.mitre.org/techniques/T1106/) | Partial | [PowerShell references native memory allocation and writes alongside a native thread creation call.](../google-secops-yaral/windows-endpoint/review_native_thread_memory.yaral) | SIEM + EDR |
| [T1134.001](https://attack.mitre.org/techniques/T1134/001/) | Partial | [PowerShell references opening and duplicating a process token alongside impersonation.](../google-secops-yaral/windows-endpoint/review_existing_token_impersonation.yaral) | SIEM + EDR |
| [T1134.003](https://attack.mitre.org/techniques/T1134/003/) | Partial | [PowerShell combines explicit new credentials logon semantics with impersonation.](../google-secops-yaral/windows-endpoint/review_new_token_impersonation.yaral) | SIEM + EDR |
| [T1547.008](https://attack.mitre.org/techniques/T1547/008/) | Partial | [Registry utility arguments reference an LSA security package change and a DLL in the public profile.](../google-secops-yaral/windows-endpoint/review_lsa_profile_package.yaral) | SIEM + EDR |

### Review of 33 P1 gaps

The [review register](p1-33.csv) records all outstanding P1 decisions at 23fb321. The 416 gaps then comprised 29 P1, 230 P2, 72 P3 and 85 parents. Prioritize independent process and thread tracing for injection variants and verified file or registry writes linked to privileged consumers for service weaknesses. Preserve separate evidence requirements for browser interception, application token theft and ticket forgery.

All four detections require full process creation arguments. They identify co-occurring strings in one event. Comments, test code and unrelated arguments can match. Script files, encoded arguments, alternate interpreters and truncation can hide these signals. Verify command-line collection and access controls before use.

- **Windows APC** requires all three API names. Check script block logs and trace the write to the address executed by the target thread. A declaration alone cannot establish dispatch. Exclude documented interop tests.
- **Windows token creation** requires both API names and a shell reference. Check the actual child, creator and token logon sessions. Suppress verified management tools by signer and host role.
- **Linux modules** requires inline Python and a shared object reference under /dev/shm. Check loaded file mappings and exclude known build workers. SecOps and Falcon allow versioned Python 3 names. Legacy DV uses a broader substring. Test a normal system library as a control.
- **macOS** covers the short [LLDB](https://lldb.llvm.org/man/lldb.html) name selector with a core capture request. Verify that securityd was the actual target and that attachment succeeded. Exclude approved diagnostics. PID-based targeting and interactive commands are blind spots.

Run python attack/test_p1_33.py offline. Replay the examples with one required term removed in each console. Legacy DV uses literal whitespace.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1055.004](https://attack.mitre.org/techniques/T1055/004/) | Partial | [PowerShell arguments reference APC queuing together with remote allocation and memory writes.](../google-secops-yaral/windows-endpoint/review_apc_memory_markers.yaral) | SIEM + EDR |
| [T1129](https://attack.mitre.org/techniques/T1129/) | Partial | [Inline Python references a ctypes library load and a shared object under shared memory.](../google-secops-yaral/linux-macos/review_python_shm_module.yaral) | SIEM + EDR |
| [T1134.002](https://attack.mitre.org/techniques/T1134/002/) | Partial | [PowerShell references token duplication and token-based process creation alongside a command shell.](../google-secops-yaral/windows-endpoint/review_token_shell_markers.yaral) | SIEM + EDR |
| [T1555.002](https://attack.mitre.org/techniques/T1555/002/) | Partial | [LLDB targets securityd by name with an explicit core capture request.](../google-secops-yaral/linux-macos/review_securityd_debug_core.yaral) | SIEM + EDR |

### Review of 37 P1 gaps

The [decision register](p1-37.csv) tracks all P1 IDs open at 1b602a7. Four new leads bring the outstanding total at that point to 420 IDs including 33 P1, 230 P2, 72 P3 and 85 parent IDs. Retain the prior evidence requirements for the other 33. In particular, ordinary module loads cannot establish injection, a login cannot establish token theft and missing KDC logs cannot establish ticket forgery.

#### Deployment and controls

- **Windows command lines** require untruncated process creation data. The [Hashcat](https://hashcat.net/wiki/doku.php?id=example_hashes) selection covers explicit NTLM dictionary options and an NTDS filename marker. Exclude recovery labs and validate input provenance securely. Check a different hash mode as a negative control. The PowerShell selection covers inline managed loaders. Verify data flow and invocation with script block logs. Decoding alone should fail. Renamed tools, alternate syntax, encoded commands and truncated fields can escape these rules. Legacy Deep Visibility uses literal spacing.
- **Linux tracing** requires a trusted central sensor in linux_trace_sensors. Populate successful_ptrace_poke_operations with successful [PTRACE_POKETEXT and PTRACE_POKEDATA](https://man7.org/linux/man-pages/man2/ptrace.2.html) event types only. Resolve the target at syscall time using namespace and process lifetime, then map its full path and stable instance key. Populate protected_linux_service_images with exact service paths. Test denied writes and read-only requests. A write does not establish execution.
- **Windows lineage** requires two independent records within one minute. Populate kernel_creator_sensors and actual_creator_events from kernel creator telemetry, assigned_parent_sensors and assigned_parent_events from process tree data. Map creator and assigned parent respectively to principal.process and the same child to target.process. Normalize all product_specific_process_id values to one shared process start key scheme before comparison. Reject placeholders, recycled PIDs and inconsistent hostnames. Replay an unrelated child and a matching parent as negative controls. Standard parent-only feeds cannot supply this comparison.

Use tenant-scoped STRING reference lists. Keep the two central detections disabled until enrichment and join semantics are verified. Run python attack/test_p1_37.py and replay positive and negative records in each console.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1055.008](https://attack.mitre.org/techniques/T1055/008/) | Partial | [A temporary Linux executable successfully writes into a protected process with ptrace.](../google-secops-yaral/endpoint-alerts/review_protected_ptrace_write.yaral) | SIEM Only |
| [T1110.002](https://attack.mitre.org/techniques/T1110/002/) | Partial | [Hashcat requests an NTLM dictionary attack with an NTDS-named input.](../google-secops-yaral/windows-endpoint/review_ntds_cracking.yaral) | SIEM + EDR |
| [T1134.004](https://attack.mitre.org/techniques/T1134/004/) | Partial | [A script host creates a shell with an independently reported, different trusted parent.](../google-secops-yaral/endpoint-alerts/review_creator_parent_disagreement.yaral) | SIEM Only |
| [T1620](https://attack.mitre.org/techniques/T1620/) | Partial | [PowerShell combines Base64 decoding with a managed assembly load and entry point invocation.](../google-secops-yaral/windows-endpoint/review_managed_memory_load.yaral) | SIEM + EDR |

### Review of 43 P1 gaps

The [register](p1-43.csv) records the decision for each gap open at 649c403 and collection needs for deferred IDs. The 424 gaps then comprised 37 P1, 230 P2, 72 P3 and 85 parent IDs. Only the Outlook configuration is directly observed. The other five signals need corroboration.

#### Deployment and controls

Create the STRING reference lists named in each central rule using verified local values. Scope joins and lists to a single tenant. Disable detections where the following evidence is unavailable.

- **Outlook** requires an auditor that decodes an enabled run-program or script action from a successful mailbox rule change. Map mailbox ID to target.user.userid and rule ID to target.resource.name. Exclude disabled actions, ordinary forwarding and failed changes. Confirm client support and execution separately.
- **Cookie identity** requires authoritative successful issuance and accepted signed-cookie logs. Normalize target.application and target.user.userid in one issuer namespace. Map a unique immutable issuance identifier to network.session_id on both sides. Never ingest raw cookies. Exclude delegation, subject switching and reused session IDs. Replay a same-subject event as a negative control. A conflict can indicate a logging defect. Forgery without a matching issuance record is invisible.
- **Transfer DLP** requires product-confirmed delivery, sensitive classification, unmanaged recipient and symmetric-only transfer protocol evidence. Normalize destination hostnames and maintain approved recipients. Exclude blocked attempts and ordinary TLS. Confirm that the channel is separate from C2 before escalation.
- **Windows** requires child and parent process images and original vault arguments. Check parent attribution and drive normalization. Compare the service image with its configured unquoted path. A nested Program.exe should fail the root check. Review approved inventory scripts and confirm credential access separately from enumeration.
- **macOS** requires original defaults arguments. Compare temporary app references with authorized provisioning and inspect the saved host preference and next login. A preference read should fail. Direct plist edits can bypass this signal.

Run python attack/test_p1_43.py offline and replay representative records in each console before deployment.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1048.001](https://attack.mitre.org/techniques/T1048/001/) | Partial | [A transfer sensor confirms sensitive data delivery to an unmanaged receiver using a shared-secret protocol.](../google-secops-yaral/database-dlp-storage/review_symmetric_external_delivery.yaral) | SIEM Only |
| [T1137.005](https://attack.mitre.org/techniques/T1137/005/) | Direct | [An enabled Outlook rule has a decoded program-launch or script action.](../google-secops-yaral/email-security/review_outlook_executable_rule.yaral) | SIEM Only |
| [T1547.007](https://attack.mitre.org/techniques/T1547/007/) | Partial | [A host-specific macOS login window change references a temporary application for reopening.](../google-secops-yaral/linux-macos/review_loginwindow_reopen.yaral) | SIEM + EDR |
| [T1555.004](https://attack.mitre.org/techniques/T1555/004/) | Partial | [Office or a script host launches the Windows vault utility to enumerate credentials.](../google-secops-yaral/windows-endpoint/review_vault_script_parent.yaral) | SIEM + EDR |
| [T1574.009](https://attack.mitre.org/techniques/T1574/009/) | Partial | [Windows Service Control Manager launches Program.exe at the volume root.](../google-secops-yaral/windows-endpoint/review_service_root_program.yaral) | SIEM + EDR |
| [T1606.001](https://attack.mitre.org/techniques/T1606/001/) | Partial | [An application accepts a signed cookie for a privileged identity different from the recorded issuance subject.](../google-secops-yaral/identity-saas/review_cookie_subject_conflict.yaral) | SIEM Only |

### Review of 50 P1 gaps

The [review register](p1-50.csv) covers the 50 P1 IDs outstanding at 5e35493. The Outlook rule directly observes a configuration attempt. Six other families provide partial evidence. The 430 gaps then comprised 43 P1, 230 P2, 72 P3 and 85 parent IDs. Prioritize independent kernel creator data for T1134.004 and service ticket validation for T1558.002.

#### Deployment and controls

Enable each rule only where the fields below have been verified. Scope correlation and STRING lists to one organization. Validate actual [UDM fields](https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list) against representative samples.

- **Process replacement and control traffic** require [Sysmon event 25](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events) enriched with Type in metadata.description and ProcessGuid in target.process.product_specific_process_id. Populate c2_sensor_products and confirmed_c2_rules with trusted network products and established control channel findings. Resolve the flow to its originating process using endpoint socket telemetry and place the same GUID in principal.process.product_specific_process_id. Reject missing or placeholder IDs. Replay a matching outbound flow within ten minutes and repeat with a different GUID or host. Check process image, thread and resume history. Other forms of tampering may also trigger the event.
- **SAML** requires saml_service_providers and successful_signed_saml_logins from the relying party. Scope protected_saml_apps and privileged_saml_users to one issuer trust boundary. In target.resource.name place the lowercase SHA-256 fingerprint of the certificate that verified the accepted assertion. Maintain authorized_saml_signers from independent issuer records including rollover keys. Reject unknown or placeholder values during ingestion. Treat an inventory mismatch as an investigation lead. Check issuance history and trust configuration. Forgery using an authorized signing key can escape this rule.
- **Windows and Linux** require original process arguments. For [Outlook](https://cloud.google.com/blog/topics/threat-intelligence/breaking-the-rules-tough-outlook-for-home-page-attacks), confirm legacy rendering is enabled. For [proc memory](https://attack.mitre.org/techniques/T1055/009/), verify the write succeeded and correlate with target execution. Check reversed input and output as a negative control. Legacy DV uses substrings and can include nonnumeric paths.
- **macOS** requires process events for codesign, installer and osascript. Compare against approved build agents, package deployment and accessibility automation. Inspect actual signature, package hooks and desktop activity. Test a trusted package without an override and a signing operation outside temporary storage.

Run python attack/test_p1_50.py for offline checks and replay the controls in the relevant consoles.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1055.009](https://attack.mitre.org/techniques/T1055/009/) | Partial | [Disk copying utility targets a numbered process memory file with input from temporary storage.](../google-secops-yaral/linux-macos/detect_proc_memory_write.yaral) | SIEM + EDR |
| [T1055.012](https://attack.mitre.org/techniques/T1055/012/) | Partial | [Sysmon reports image replacement before a network sensor identifies a control channel from the same process.](../google-secops-yaral/endpoint-alerts/detect_replaced_image_control_channel.yaral) | SIEM Only |
| [T1137.004](https://attack.mitre.org/techniques/T1137/004/) | Direct | [Registry utility assigns an HTTP home page to the Outlook Inbox.](../google-secops-yaral/windows-endpoint/detect_outlook_remote_homepage.yaral) | SIEM + EDR |
| [T1546.016](https://attack.mitre.org/techniques/T1546/016/) | Partial | [Installer utility requests installation of an untrusted temporary package on the macOS system volume.](../google-secops-yaral/linux-macos/detect_untrusted_installer_package.yaral) | SIEM + EDR |
| [T1553.002](https://attack.mitre.org/techniques/T1553/002/) | Partial | [Code signing utility requests replacement of an application signature in temporary storage using a Developer ID.](../google-secops-yaral/linux-macos/detect_temporary_app_signing.yaral) | SIEM + EDR |
| [T1606.002](https://attack.mitre.org/techniques/T1606/002/) | Partial | [A protected service accepts a privileged SAML login signed by a key outside the verified issuer inventory.](../google-secops-yaral/identity-saas/detect_unexpected_saml_signer.yaral) | SIEM Only |
| [T1674](https://attack.mitre.org/techniques/T1674/) | Partial | [AppleScript simulates keyboard input in a command referencing Terminal and an HTTPS download.](../google-secops-yaral/linux-macos/detect_scripted_terminal_input.yaral) | SIEM + EDR |

### Review of 59 P1 gaps

The [decision register](p1-59.csv) covers the 59 P1 IDs outstanding at 5a88df1. One new family directly observes a Mach-O load command insertion attempt. Eight offer partial evidence. That review left 50 P1 IDs among 437 outstanding IDs. The next priorities at that point were process image replacement and resume telemetry for T1055.012, kernel creator attribution for T1134.004 and comprehensive ticket issuance evidence for T1558.002.

#### Deployment and replay requirements

Scope each rule to one organization. Check the [UDM fields](https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list) on sanitized events. The central rules require local enrichment and STRING reference lists. Keep a rule disabled until its prerequisites are verified.

- **Process telemetry** requires full image paths and original arguments. Confirm actual Word template contents, shortcut destination and effective PATH order. The Bash rule needs command text visible at launch and can miss interactive traps. Verify the resulting Mach-O load commands and library signer on macOS. Legacy DV uses literal fragments and can match broader paths and different argument order. Test an ordinary template backup and a PATH append as controls.
- **Remote DCOM** needs remote_com_auditors and completed_remote_mmc_activations for successful remote activations with the resolved server process ID. Exclude approved_com_clients. Join to the direct MMC shell child on canonical destination host and process ID within two minutes. Test mismatched PIDs, different hosts and local activation. Check process start times for PID reuse. Isolated endpoint events lack remote attribution.
- **Remote console hardware** needs nac_inventory_sources and verified_remote_kvm_attachments for identified physical devices. Exclude approved_console_devices. From console_session_sources require established_external_console_sessions indicating actual interactive sessions within 30 minutes of attachment. Resolve a common immutable device ID across both feeds. A generic vendor hostname or address lease is insufficient.
- **Messaging** needs chat_audit_sources and confirmed_message_reads with credential classifications from chat_credential_classifiers. Exclude approved_chat_reviewers. Enrich target.resource.name with a globally unique message ID and network.session_id with an opaque conversation ID. Use only confirmed reads. Avoid storing message text. Test five distinct classified messages in two conversations in five minutes against duplicates and a single conversation.
- **SFTP** needs transfer_dlp_products and completed_sftp_public_key_exchange restricted to completed SFTP delivery with independently verified asymmetric key exchange. Require sensitive_unmanaged_upload_policies and exclude approved_sftp_partners. Test 1 MiB versus one byte less, blocked uploads and incomplete sessions. Verify independence from the control channel before assigning [T1048.002](https://attack.mitre.org/techniques/T1048/002/) during investigation.

Run python attack/test_p1_59.py for offline checks. Replay the cases in the corresponding vendor consoles before deployment.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1021.003](https://attack.mitre.org/techniques/T1021/003/) | Partial | [Remote COM activation precedes a shell launched by the activated MMC process.](../google-secops-yaral/windows-endpoint/audit_remote_com_shell.yaral) | SIEM Only |
| [T1048.002](https://attack.mitre.org/techniques/T1048/002/) | Partial | [An unmanaged destination receives a sensitive SFTP upload through a verified public-key exchange.](../google-secops-yaral/database-dlp-storage/audit_external_sftp_delivery.yaral) | SIEM Only |
| [T1137.001](https://attack.mitre.org/techniques/T1137/001/) | Partial | [PowerShell references Downloads and requests a forced overwrite of the default Word template.](../google-secops-yaral/windows-endpoint/audit_word_template_replace.yaral) | SIEM + EDR |
| [T1219.003](https://attack.mitre.org/techniques/T1219/003/) | Partial | [An unapproved hardware console identified by NAC establishes an external remote control session.](../google-secops-yaral/network-firewall/audit_unmanaged_remote_console.yaral) | SIEM Only |
| [T1546.005](https://attack.mitre.org/techniques/T1546/005/) | Partial | [Bash command text references an HTTPS download, a temporary path and an exit trap.](../google-secops-yaral/linux-macos/audit_shell_exit_trap.yaral) | SIEM + EDR |
| [T1546.006](https://attack.mitre.org/techniques/T1546/006/) | Direct | [Mach-O editing utility requests adding a temporary dynamic library to an installed application.](../google-secops-yaral/linux-macos/audit_temporary_dylib_insert.yaral) | SIEM + EDR |
| [T1547.009](https://attack.mitre.org/techniques/T1547/009/) | Partial | [PowerShell saves a startup shortcut with encoded command arguments.](../google-secops-yaral/windows-endpoint/audit_startup_shortcut_shell.yaral) | SIEM + EDR |
| [T1552.008](https://attack.mitre.org/techniques/T1552/008/) | Partial | [An account reads five distinct credential-classified chat messages across multiple conversations.](../google-secops-yaral/identity-saas/audit_chat_secret_reads.yaral) | SIEM Only |
| [T1574.007](https://attack.mitre.org/techniques/T1574/007/) | Partial | [Environment utility places a public user subdirectory first in the machine search path.](../google-secops-yaral/windows-endpoint/audit_public_path_prepend.yaral) | SIEM + EDR |

### Review of 74 P1 gaps

The [review register](p1-74.csv) covers all 74 P1 IDs deferred at dc73dd5. Six families observe an action or attempt directly and nine provide partial leads. That review left 59 P1 gaps among 446 outstanding IDs. Prioritize independent image replacement evidence for T1055.012, kernel creator identity for T1134.004 and complete service ticket validation for T1558.002.

#### Deployment and controls

Use a single organization per scope, canonical identifiers and populated STRING lists. Verify [UDM fields](https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list) in the actual parser. Enable only after validating the required fields and classifications with positive and negative samples. The default window is five minutes with thirty-minute suppression.

- **Windows** requires full process paths and arguments. Review boot state and signed driver workflows for [test signing](https://attack.mitre.org/techniques/T1553/006/). Confirm the affected association, process integrity or library load separately. Test signing off and ordinary editor registration should fail. Legacy DV uses literal substrings and can miss quoting and spacing variants.
- **macOS** requires process arguments. Verify prompt acceptance, effective privacy grants and login item creation. Restrict [StartupItems](https://attack.mitre.org/techniques/T1037/005/) and [emond](https://attack.mitre.org/techniques/T1546/014/) to legacy hosts where the corresponding services actually run. Compare against signed installers and device management workflows.
- **Network AAA** requires device_config_sources and applied_aaa_changes for confirmed active configuration changes. Map one normalized IOS method list to metadata.description. Maintain production_appliances and aaa_change_operators. Reject failed commands, staged changes and known recovery actions.
- **vSphere** requires vsphere_lifecycle_sources and completed_vib_signature_overrides restricted to completed VIB installs with explicit verification bypass. Bind protected_esxi_hosts to destination ESXi names and approved_vib_sha256 to lowercase package digests. A queued job or file upload must fail. Verify actual package state on the host.
- **AD CS** requires 4887 from issuing_ca_hosts enriched by CA and request ID. Resolve requester and effective certificate subject to comparable directory IDs. Use target.resource.name for authentication_templates, restrict protected_certificate_subjects and maintain delegated_enrollment_agents. Reject unresolved identities and renewals where both identities match. Inspect delegation and subsequent use.
- **API authorization** requires api_authorization_sources and accepted_delegated_token_events scoped to protected_api_audiences. Map an opaque identifier unique to one access token to network.session_id. Never ingest the token. Require one independently verified device ID and one trusted client IP per request. Replay two events with different devices and IPs, then hold the device fixed or change the token. Exclude shared brokers and unstable IDs.
- **DLP** requires transfer_dlp_products, completed_upload_events and sensitive_unmanaged_upload_policies. Exclude approved_scheduled_destinations. In 150 minutes, require three distinct UTC hours and one minute-of-hour per actor, site and policy. Test across midnight and perturb one timestamp. A different minute in the window can suppress the match. Review scheduling records and synchronization jobs.

Run python attack/test_p1_74.py for offline checks and replay the controls in vendor consoles.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1029](https://attack.mitre.org/techniques/T1029/) | Partial | [One user delivers sensitive data to the same unmanaged host in the same minute of three consecutive UTC hours.](../google-secops-yaral/database-dlp-storage/watch_hourly_sensitive_transfer.yaral) | SIEM Only |
| [T1037.005](https://attack.mitre.org/techniques/T1037/005/) | Partial | [A temporary directory is recursively copied into legacy macOS StartupItems.](../google-secops-yaral/linux-macos/watch_legacy_startup_copy.yaral) | SIEM + EDR |
| [T1505.006](https://attack.mitre.org/techniques/T1505/006/) | Direct | [A protected ESXi host installs a VIB outside the approved inventory through a verification override.](../google-secops-yaral/virtualization/watch_esxi_unapproved_vib.yaral) | SIEM Only |
| [T1546.001](https://attack.mitre.org/techniques/T1546/001/) | Partial | [A per-user text file open handler redirects to PowerShell.](../google-secops-yaral/windows-endpoint/watch_user_text_handler.yaral) | SIEM + EDR |
| [T1546.014](https://attack.mitre.org/techniques/T1546/014/) | Partial | [A temporary property list is copied to the macOS event monitor rules directory.](../google-secops-yaral/linux-macos/watch_emond_rule_stage.yaral) | SIEM + EDR |
| [T1547.015](https://attack.mitre.org/techniques/T1547/015/) | Direct | [AppleScript requests a hidden login item referencing temporary storage.](../google-secops-yaral/linux-macos/watch_temporary_login_item.yaral) | SIEM + EDR |
| [T1548.002](https://attack.mitre.org/techniques/T1548/002/) | Partial | [A per-user Settings handler points to PowerShell.](../google-secops-yaral/windows-endpoint/watch_user_settings_redirect.yaral) | SIEM + EDR |
| [T1548.004](https://attack.mitre.org/techniques/T1548/004/) | Direct | [AppleScript requests administrator privileges for a shell action referencing a temporary path.](../google-secops-yaral/linux-macos/watch_privileged_applescript_temp.yaral) | SIEM + EDR |
| [T1548.006](https://attack.mitre.org/techniques/T1548/006/) | Partial | [SQLite utility attempts to update an authorization decision in a macOS privacy database.](../google-secops-yaral/linux-macos/watch_privacy_database_update.yaral) | SIEM + EDR |
| [T1550.001](https://attack.mitre.org/techniques/T1550/001/) | Partial | [One delegated access token authorizes protected API requests from distinct devices and IP addresses.](../google-secops-yaral/identity-saas/watch_access_token_device_conflict.yaral) | SIEM Only |
| [T1553.003](https://attack.mitre.org/techniques/T1553/003/) | Direct | [Registry console assigns a signature retrieval provider to a public user path.](../google-secops-yaral/windows-endpoint/watch_sip_provider_redirect.yaral) | SIEM + EDR |
| [T1553.006](https://attack.mitre.org/techniques/T1553/006/) | Direct | [Boot configuration utility requests Windows test signing.](../google-secops-yaral/windows-endpoint/watch_test_signing_enabled.yaral) | SIEM + EDR |
| [T1556.004](https://attack.mitre.org/techniques/T1556/004/) | Direct | [An unexpected operator applies a default device login policy with an unauthenticated fallback.](../google-secops-yaral/network-firewall/watch_device_aaa_fallback.yaral) | SIEM Only |
| [T1574.014](https://attack.mitre.org/techniques/T1574/014/) | Partial | [Environment utility persists a machine-wide .NET domain manager assembly override.](../google-secops-yaral/windows-endpoint/watch_domain_manager_override.yaral) | SIEM + EDR |
| [T1649](https://attack.mitre.org/techniques/T1649/) | Partial | [A CA issues an authentication certificate for a protected identity to a different requester.](../google-secops-yaral/identity-saas/watch_certificate_identity_conflict.yaral) | SIEM Only |

### Review of 95 P1 gaps

The [review register](p1-95.csv) covers every deferred P1 ID at 0501231. Twenty new families add 12 direct observations and eight partial leads. The existing [Mavinject rule](../google-secops-yaral/windows-endpoint/gap_mavinject_library.yaral) already detects a [running-process DLL injection request](https://attack.mitre.org/techniques/T1218/013/). It retains T1218.013 and now also credits [T1055.001](https://attack.mitre.org/techniques/T1055/001/). Verify the resulting module load before claiming successful injection.

That review left 74 P1 IDs among 461 outstanding IDs. The register records the next evidence needed per deferred ID. Prioritize image replacement and resume events for T1055.012, token provenance for T1134.001 and service-side validation against issuance history for T1558.002. An ordinary process launch or logon cannot establish those behaviors.

#### Sensor requirements and acceptance checks

Use a separate scope per organization. Reference lists are STRING lists containing exact, canonical local values. Verify [UDM bindings](https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list) against the installed parser and enrich missing fields before enabling alerts. The five-minute default window changes to ten minutes for upload parts and fifteen minutes after sign-in for the hybrid correlation. Suppression lasts thirty minutes.

- **Windows and container hosts** require process creation, full image and original arguments. Verify actual registry changes, new module loads, [extension installations](https://code.visualstudio.com/docs/configure/extensions/extension-marketplace) and [IIS module registration](https://learn.microsoft.com/en-us/iis/get-started/introduction-to-iis/iis-modules-overview). Check browser policy and update URL. The Docker rule covers a local CLI request. Verify the daemon context and resulting workload. Legacy DV uses substrings and cannot enforce all regex boundaries. Test a quiet shim install versus removal and a container with and without a host root mount. API-only changes and other command forms can be missed.
- **Network logon script** requires DC event 5136 with scriptPath value addition. Emit scriptPath:ValueAdded:UNC only after parsing a UNC path. Set target.hostname to the resolved share server and target.user.userid to the affected account. Maintain domain_controllers and approved_logon_script_hosts. Test approved shares and deletion events as controls.
- **Identity** requires entra_directory_audit and successful changes mapped to ALLOW. For [federation changes](https://learn.microsoft.com/en-us/azure/active-directory/hybrid/how-to-connect-monitor-federation-changes), map the domain to target.administrative_domain and maintain protected_federated_domains and federation_change_operators. Verify the actual change to trust settings.
- **Delegated administration** requires independently confirmed delegation. Map the partner and customer tenant IDs to principal and target administrative_domain, respectively. Maintain delegated_partner_tenants, managed_customer_tenants, protected_directory_roles and authorized_partner_role_managers. Use target.resource.name for role ID. Scope each list to an authorized relationship. Reject same-tenant grants.
- **Hybrid portal access** needs entra_portal_signins, cloud_admin_portals, synchronized_directory_users, protected_directory_roles and approved_cloud_role_managers. Bind the two feeds to a common opaque network.session_id and immutable actor ID. A request correlation ID shared by unrelated sessions is insufficient. Test a successful sign-in followed by a grant, then vary either ID or reverse order.
- **Device authentication** requires appliance_aaa_products and factory_admin_remote_logins enriched by vendor, device and built-in account ID. Never derive factory status from an admin-like name. Restrict production_appliances and exclude appliance_admin_bastions. Successful login does not establish use of a factory password.
- **On-premises Exchange** requires successful [Install-TransportAgent](https://learn.microsoft.com/en-us/powershell/module/exchange/install-transportagent) audit results from exchange_server_audit with agent name in target.resource.name. Set protected_exchange_servers and transport_deployers. Reject failed commands and confirm actual agent enablement.
- **DLP** requires transfer_dlp_products. Use completed_bluetooth_sends and sensitive_unmanaged_bluetooth_policies only for verified delivery to an unmanaged receiver. Map its identity to target.asset_id and file size to target.file.size. A Bluetooth application launch or blocked copy is insufficient. For completed_upload_events and sensitive_unmanaged_upload_policies, require an unmanaged destination, stable source object ID in target.resource.name, unique part ID in metadata.product_log_id and per-part payload size in network.sent_bytes. Exclude approved_multipart_hosts. Test twelve equal parts of 64 KiB against eleven, retries of one part, mixed objects and parts of 1 MiB. Common multipart clients can also produce fixed-size requests.

Run python attack/test_p1_95.py for offline selection and inventory checks. Replay sanitized samples in each applicable vendor console before enabling the alerts.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1011.001](https://attack.mitre.org/techniques/T1011/001/) | Partial | [DLP records a completed sensitive file transfer to an unmanaged Bluetooth receiver.](../google-secops-yaral/database-dlp-storage/signal_bluetooth_sensitive_transfer.yaral) | SIEM Only |
| [T1021.007](https://attack.mitre.org/techniques/T1021/007/) | Partial | [A synchronized account enters a cloud administration portal and grants a privileged role in the same session.](../google-secops-yaral/identity-saas/signal_hybrid_cloud_role_change.yaral) | SIEM Only |
| [T1030](https://attack.mitre.org/techniques/T1030/) | Partial | [One actor delivers at least twelve distinct equal-sized sensitive parts of the same object to an unmanaged site.](../google-secops-yaral/database-dlp-storage/signal_uniform_sensitive_uploads.yaral) | SIEM Only |
| [T1037.003](https://attack.mitre.org/techniques/T1037/003/) | Direct | [Directory audit records a user logon script assigned to an unapproved network share.](../google-secops-yaral/identity-saas/signal_external_logon_script.yaral) | SIEM Only |
| [T1078.001](https://attack.mitre.org/techniques/T1078/001/) | Direct | [A verified factory administrator signs in remotely to a production appliance.](../google-secops-yaral/network-firewall/signal_factory_admin_session.yaral) | SIEM Only |
| [T1137.006](https://attack.mitre.org/techniques/T1137/006/) | Direct | [Registry utility enables startup loading for an Outlook COM add-in.](../google-secops-yaral/windows-endpoint/signal_outlook_addin_load.yaral) | SIEM + EDR |
| [T1176.001](https://attack.mitre.org/techniques/T1176/001/) | Direct | [Chrome policy forces an extension with a cleartext update URL.](../google-secops-yaral/windows-endpoint/signal_extension_insecure_update.yaral) | SIEM + EDR |
| [T1176.002](https://attack.mitre.org/techniques/T1176/002/) | Direct | [VS Code requests a forced extension install from a temporary VSIX package.](../google-secops-yaral/windows-endpoint/signal_temporary_vsix.yaral) | SIEM + EDR |
| [T1199](https://attack.mitre.org/techniques/T1199/) | Partial | [A delegated partner identity grants a privileged role in a protected customer tenant.](../google-secops-yaral/identity-saas/signal_delegated_partner_role.yaral) | SIEM Only |
| [T1505.002](https://attack.mitre.org/techniques/T1505/002/) | Direct | [An unexpected administrator registers a transport agent on a protected Exchange server.](../google-secops-yaral/email-security/signal_exchange_transport_install.yaral) | SIEM Only |
| [T1505.004](https://attack.mitre.org/techniques/T1505/004/) | Direct | [IIS administration utility installs a native module from a public user directory.](../google-secops-yaral/windows-endpoint/signal_iis_public_module.yaral) | SIEM + EDR |
| [T1543.005](https://attack.mitre.org/techniques/T1543/005/) | Direct | [Container CLI requests a privileged auto-restarting container with the host root mounted.](../google-secops-yaral/containers-kubernetes/signal_privileged_restart_container.yaral) | SIEM + EDR |
| [T1546.011](https://attack.mitre.org/techniques/T1546/011/) | Direct | [Quiet shim database installation references a temporary file.](../google-secops-yaral/windows-endpoint/signal_shim_install.yaral) | SIEM + EDR |
| [T1546.013](https://attack.mitre.org/techniques/T1546/013/) | Partial | [PowerShell appends to a profile in a command referencing Base64 decoding.](../google-secops-yaral/windows-endpoint/signal_profile_append.yaral) | SIEM + EDR |
| [T1546.015](https://attack.mitre.org/techniques/T1546/015/) | Partial | [A user COM registration points to a library in a public user folder.](../google-secops-yaral/windows-endpoint/signal_user_com_library.yaral) | SIEM + EDR |
| [T1547.002](https://attack.mitre.org/techniques/T1547/002/) | Direct | [Registry utility sets the LSA authentication package list.](../google-secops-yaral/windows-endpoint/signal_authentication_package.yaral) | SIEM + EDR |
| [T1547.012](https://attack.mitre.org/techniques/T1547/012/) | Direct | [Registry utility sets the driver for a print processor.](../google-secops-yaral/windows-endpoint/signal_print_processor_library.yaral) | SIEM + EDR |
| [T1553.005](https://attack.mitre.org/techniques/T1553/005/) | Partial | [PowerShell combines recursive Downloads enumeration with file unblocking.](../google-secops-yaral/windows-endpoint/signal_bulk_download_unblock.yaral) | SIEM + EDR |
| [T1556.007](https://attack.mitre.org/techniques/T1556/007/) | Direct | [An unexpected administrator changes federation settings on a protected domain.](../google-secops-yaral/identity-saas/signal_domain_federation_change.yaral) | SIEM Only |
| [T1556.008](https://attack.mitre.org/techniques/T1556/008/) | Partial | [A network provider library path is set under a user profile.](../google-secops-yaral/windows-endpoint/signal_network_provider_library.yaral) | SIEM + EDR |

### P1 follow-up

The [follow-up register](p1-followup.csv) covers all 115 deferred P1 IDs at ade0d5a. Fourteen new rules observe a specific action or attempt and six yield partial evidence. That pass left 95 P1 IDs among 482 outstanding IDs. The original reviews are retained for comparison.

Start with the Windows cache and Group Policy searches where full process arguments are available. Verify directory audit coverage before enabling the changes to replication or password policy. Next, collect image replacement and thread evidence for T1055.012, independent issuance evidence for T1558.002 and signed extension inventory for T1176.001 and T1176.002. The 95-ID review now covers specific browser and IDE installation requests. Image replacement and silver tickets remain uncredited.

#### Deployment and replay

Use a single organization per correlation, five-minute match windows and 30-minute suppression. Verify the following [UDM mappings](https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list) against real events. Enrichment is required where the parser lacks those fields. Populate STRING lists with exact canonical values and keep the rule disabled if a required field or list is missing.

- **Process searches** require the executable image and original arguments. Shell builtins, API calls and renamed programs can bypass these selections. Check actual object changes, token privileges and read results. A command does not establish a successful operation. Legacy DV uses substrings, so verify numeric cache slots, disk device boundaries and copy direction manually. Replay a numbered cache reference and a nonnumeric control. Confirm Sticky Keys debugger alerts are deduplicated against the generic IFEO rule.
- **Active Directory** requires domain_controllers containing reporting DC names. For [5137](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5137), normalize the object class to ObjectClass=nTDSDSA in metadata.description and the DN to target.resource.name. Exclude authorized promotions through replica_provisioners. For 5136 pair deleted and added userAccountControl values by DC, object GUID and operation correlation ID. Emit ENCRYPTED_TEXT_PWD_ALLOWED:0->1 only for a confirmed [bit 128 transition](https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/useraccountcontrol-manipulate-account-properties). Resolve the target account and maintain reversible_storage_exceptions. Reject unchanged bits and incomplete pairs.
- **Local administrators** require successful [4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) records. Resolve the target SID to a local SAM administrator on a member host, then emit LogonType=3 AccountScope=Local IsAdmin=true or the equivalent for type 10. Exclude DCs, domain users and placeholder or shared source addresses. Populate windows_member_hosts and admin_management_ips. Test three different computers versus three events on one computer.
- **Entra** requires [completed PIM activation](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities), ALLOW, the beneficiary in target.user.userid and the role ID in target.resource.name. Maintain entra_directory_audit, protected_pim_roles and approved_pim_beneficiaries per policy scope. Reject approval-only events.
- **GitHub** requires [App installation events](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/security-log-events) from github_org_audit_sources. Map the organization to target.administrative_domain and stable app ID to target.resource.name. Maintain protected_github_orgs, approved_github_app_ids and github_integration_admins. Test a new installation versus a permission update.
- **Credential stuffing** requires [AWS WAF ATP](https://docs.aws.amazon.com/waf/latest/developerguide/waf-atp-deploying.html) labels in security_result.rule_name. Use aws_waf_atp_sources and join application request IDs to trusted client IPs and stable pseudonymous login identifiers in target.user.userid. Never ingest submitted passwords. Test five distinct labeled accounts versus four and repeated requests for one account. Both blocked and allowed attempts count.
- **FTP** requires transfer_dlp_products with verified completed_cleartext_ftp_uploads and external_sensitive_ftp_policies. Exclude approved_ftp_partners, encrypted sessions and blocked transfers. Check independent network evidence for an existing control channel before attributing alternate-protocol exfiltration.
- **VNC** requires remote_access_brokers and established_vnc_sessions for actual session starts. Populate protected_vnc_hosts and vnc_support_staff. Verify the target is the destination computer and the source is the original client. Split three sessions across users or clients to check that unrelated access never combines.

Run python attack/test_followup.py for static checks and replay sanitized events in each vendor console. Offline checks cannot establish parser fidelity or production alert rates.

| ID | Evidence | Rule | Deployment |
|---|---|---|---|
| [T1003.005](https://attack.mitre.org/techniques/T1003/005/) | Direct | [Registry console requests a numbered cached domain logon value.](../google-secops-yaral/windows-endpoint/priority_domain_cache_query.yaral) | SIEM + EDR |
| [T1003.007](https://attack.mitre.org/techniques/T1003/007/) | Partial | [Search utility looks for password references in a numbered process environment.](../google-secops-yaral/linux-macos/priority_proc_environment_password.yaral) | SIEM + EDR |
| [T1006](https://attack.mitre.org/techniques/T1006/) | Direct | [Disk copying utility reads a whole disk device into temporary storage.](../google-secops-yaral/linux-macos/priority_raw_disk_to_temp.yaral) | SIEM + EDR |
| [T1021.005](https://attack.mitre.org/techniques/T1021/005/) | Direct | [One account opens VNC sessions to three protected hosts through a remote access gateway in five minutes.](../google-secops-yaral/vpn-remote-access/priority_vnc_jump_fanout.yaral) | SIEM Only |
| [T1037.004](https://attack.mitre.org/techniques/T1037/004/) | Direct | [A temporary file is copied over the system rc.local startup script.](../google-secops-yaral/linux-macos/priority_rc_local_replace.yaral) | SIEM + EDR |
| [T1048.003](https://attack.mitre.org/techniques/T1048/003/) | Partial | [DLP confirms a sensitive file transfer to an unmanaged external host using cleartext FTP.](../google-secops-yaral/database-dlp-storage/priority_sensitive_plaintext_ftp.yaral) | SIEM Only |
| [T1053.002](https://attack.mitre.org/techniques/T1053/002/) | Direct | [A one-time scheduler reads a temporary job file for immediate or relative execution.](../google-secops-yaral/linux-macos/priority_at_temp_job.yaral) | SIEM + EDR |
| [T1078.003](https://attack.mitre.org/techniques/T1078/003/) | Direct | [One client successfully uses local administrator identities on three member computers in five minutes.](../google-secops-yaral/identity-saas/priority_local_admin_remote_fanout.yaral) | SIEM Only |
| [T1110.004](https://attack.mitre.org/techniques/T1110/004/) | Partial | [AWS WAF flags compromised credentials for five distinct login identities from one client on one application.](../google-secops-yaral/waf-load-balancer/priority_compromised_credential_burst.yaral) | SIEM Only |
| [T1207](https://attack.mitre.org/techniques/T1207/) | Partial | [An unexpected principal creates a directory replication settings object on a domain controller.](../google-secops-yaral/identity-saas/priority_directory_replica_creation.yaral) | SIEM Only |
| [T1546.002](https://attack.mitre.org/techniques/T1546/002/) | Direct | [Registry console points the screen saver at a public user directory.](../google-secops-yaral/windows-endpoint/priority_public_screensaver.yaral) | SIEM + EDR |
| [T1546.008](https://attack.mitre.org/techniques/T1546/008/) | Direct | [Registry console sets a debugger for the Sticky Keys executable.](../google-secops-yaral/windows-endpoint/priority_accessibility_debugger.yaral) | SIEM + EDR |
| [T1547.010](https://attack.mitre.org/techniques/T1547/010/) | Direct | [Registry console assigns a DLL to a print port monitor.](../google-secops-yaral/windows-endpoint/priority_print_monitor_driver.yaral) | SIEM + EDR |
| [T1547.014](https://attack.mitre.org/techniques/T1547/014/) | Direct | [An Active Setup component receives a PowerShell startup command.](../google-secops-yaral/windows-endpoint/priority_active_setup_shell.yaral) | SIEM + EDR |
| [T1548.005](https://attack.mitre.org/techniques/T1548/005/) | Direct | [Entra records completed activation of a protected directory role by an unexpected beneficiary.](../google-secops-yaral/identity-saas/priority_unapproved_pim_activation.yaral) | SIEM Only |
| [T1552.006](https://attack.mitre.org/techniques/T1552/006/) | Direct | [String search targets the legacy password attribute in SYSVOL policy XML.](../google-secops-yaral/windows-endpoint/priority_gpp_secret_search.yaral) | SIEM + EDR |
| [T1556.003](https://attack.mitre.org/techniques/T1556/003/) | Partial | [Copy utility replaces a protected PAM service configuration from temporary storage.](../google-secops-yaral/linux-macos/priority_pam_stack_replace.yaral) | SIEM + EDR |
| [T1556.005](https://attack.mitre.org/techniques/T1556/005/) | Direct | [A directory change enables reversible password storage for an account.](../google-secops-yaral/identity-saas/priority_reversible_password_enabled.yaral) | SIEM Only |
| [T1574.012](https://attack.mitre.org/techniques/T1574/012/) | Partial | [A persistent CLR profiler path references a library in a public directory.](../google-secops-yaral/windows-endpoint/priority_profiler_public_library.yaral) | SIEM + EDR |
| [T1671](https://attack.mitre.org/techniques/T1671/) | Direct | [An unexpected actor installs an unapproved GitHub App in a protected organization.](../google-secops-yaral/source-control/priority_unapproved_github_app.yaral) | SIEM Only |

### P1 review

The [P1 register](p1-review.csv) covers all 137 priority IDs that were unmapped at ef785c9. Of 22 selected families, 14 directly observe an action or attempt and eight provide investigative leads. The other 115 were deferred to the follow-up above. The previous [review](gap-review.csv) remains a historical snapshot.

Start with the SID history and decoy rules where account inventories are authoritative. Then baseline registry changes and verify cross-account backup ownership. Prioritize image replacement telemetry for T1055.012, service-side ticket validation for T1558.002 and verification of successful reads beyond the T1003.005 query attempt. Process names and failed logons alone would overstate those three.

The inventory also includes ten daily rules and 35 [metric aggregations](../google-secops-yaral/metrics-aggregations/README.md) added after the baseline. Ten contribute partial evidence to already mapped IDs. Thirty-five remain contextual. Original tags are retained as comments. Login failure volume alone cannot establish credential stuffing, and multi-application access cannot identify a stolen token. The metrics POST rule now uses the metrics_ prefix to distinguish it from the existing proxy rule.

#### Deployment and validation

Use one organization per correlation scope and fully qualified identities. Populate STRING lists with observed, exact values. Verify [UDM fields](https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list) in the installed parser. The field contracts below can require enrichment. Leave each affected rule disabled until the required signals and exclusion lists are present.

- **Endpoint searches** use process creation, full executable path and original arguments. Confirm a registry mutation or file copy separately. These selectors miss direct API changes, renamed utilities and alternate quoting. Legacy DV substring matching can also include longer names. Test a write versus a read and a private key path versus its public counterpart. Baseline installers, identity agents and migration tools. Do not record raw credentials.
- **Active Directory** requires [4765](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4765) with DC in principal.hostname and actor and recipient in principal and target user IDs. Maintain domain_controllers and sid_migration_operators. For [4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624), map the destination to target.hostname and account to target.user.userid. Keep domain_decoy_accounts exclusively for non-production domain identities. Reject 4766 failures, approved migrations and ordinary logons.
- **Credential reuse** requires matching source IP, destination host and account within ten minutes. Use reuse_identity_sensors and disjoint confirmed_hash_reuse and confirmed_ticket_reuse lists of current provider findings. Normalize the successful destination 4624 description to exactly LogonType=3 AuthenticationPackage=NTLM or LogonType=3 AuthenticationPackage=Kerberos from the actual fields. Exclude generic anomalies, unknown IPs, ambiguous Negotiate events and retired alerts. Replay one matching pair and split each key independently. A verdict alone must fail.
- **Entra** requires [Register device](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) success mapped to ALLOW. Configure entra_directory_audit, protected_device_owners and device_provisioning_actors. Resolve the actual device owner to target.user.userid and unique device to target.asset_id. Reject attempted registrations and records with unresolved ownership.
- **AWS** requires successful CloudTrail CreateTrafficMirrorSession with mirror ID in target.resource.name and network_mirror_operators for authorized actors. Confirm packet delivery independently. For [Backup copy events](https://docs.aws.amazon.com/aws-backup/latest/devguide/eventbridge.html), constrain aws_backup_event_sources to trusted EventBridge feeds. Map detail-type to product_event_type and detail.state to the exact state=COMPLETED marker. Parse the 12-digit owners from sourceBackupVaultArn and destinationBackupVaultArn into principal.resource.name and target.resource.name. Maintain managed_aws_accounts, verified_external_aws_accounts and approved_backup_partners. Replay an external completion, a running job and a same-owner copy. Only the external unapproved completion qualifies.
- **Data transfers** require transfer_dlp_products with positive bytes and successful delivery. Configure completed_upload_events, sensitive_transfer_policies and external_paste_hosts for paste delivery. For [AI-enabled exfiltration](https://attack.mitre.org/techniques/T1700/), configure ai_gateway_products and ai_injection_verdicts plus agent_completed_upload_events and agent_sensitive_external_policies. Require an agent-specific completed transfer of classified data to an external recipient. Propagate one opaque run ID in network.session_id and one initiating user across both feeds. Test blocked events, changed run IDs and reversed order. Verify causality before escalation.

Run python attack/test_p1.py from the repository root for offline selectors and review consistency. Use sanitized replay in each vendor console to validate parsing, order and alert suppression.

| Technique | Evidence | Selection | Deployment |
|---|---|---|---|
| [T1020.001](https://attack.mitre.org/techniques/T1020/001/) | Partial | [An unapproved principal creates an EC2 traffic mirror session.](../google-secops-yaral/cloud-infrastructure/p1_traffic_mirror_session.yaral) | SIEM Only |
| [T1037.001](https://attack.mitre.org/techniques/T1037/001/) | Direct | [Registry console requests a user logon script assignment.](../google-secops-yaral/windows-endpoint/p1_user_logon_script.yaral) | SIEM + EDR |
| [T1037.002](https://attack.mitre.org/techniques/T1037/002/) | Direct | [Preferences utility writes a macOS login hook.](../google-secops-yaral/linux-macos/p1_mac_login_hook.yaral) | SIEM + EDR |
| [T1053.006](https://attack.mitre.org/techniques/T1053/006/) | Direct | [Systemd enables a timer unit from a temporary location.](../google-secops-yaral/linux-macos/p1_timer_from_temp.yaral) | SIEM + EDR |
| [T1078.002](https://attack.mitre.org/techniques/T1078/002/) | Direct | [A domain decoy account successfully authenticates to a Windows host.](../google-secops-yaral/identity-saas/p1_decoy_domain_logon.yaral) | SIEM Only |
| [T1098.005](https://attack.mitre.org/techniques/T1098/005/) | Direct | [A protected identity receives a device registration outside the provisioning actor list.](../google-secops-yaral/identity-saas/p1_protected_device_registration.yaral) | SIEM Only |
| [T1134.005](https://attack.mitre.org/techniques/T1134/005/) | Direct | [A domain controller reports SID history addition by an actor outside the migration list.](../google-secops-yaral/identity-saas/p1_sid_history_added.yaral) | SIEM Only |
| [T1137.002](https://attack.mitre.org/techniques/T1137/002/) | Direct | [Registry console assigns a DLL under the Office test performance key.](../google-secops-yaral/windows-endpoint/p1_office_test_library.yaral) | SIEM + EDR |
| [T1505.005](https://attack.mitre.org/techniques/T1505/005/) | Partial | [Registry console sets the Terminal Services library.](../google-secops-yaral/windows-endpoint/p1_terminal_service_library.yaral) | SIEM + EDR |
| [T1537](https://attack.mitre.org/techniques/T1537/) | Direct | [AWS Backup reports a completed vault copy from a managed account to an unapproved external account.](../google-secops-yaral/cloud-infrastructure/p1_external_backup_copy.yaral) | SIEM Only |
| [T1546.009](https://attack.mitre.org/techniques/T1546/009/) | Direct | [Registry console adds a library to AppCertDLLs.](../google-secops-yaral/windows-endpoint/p1_appcert_library.yaral) | SIEM + EDR |
| [T1546.018](https://attack.mitre.org/techniques/T1546/018/) | Direct | [A temporary file is copied into the Python site customization module.](../google-secops-yaral/linux-macos/p1_python_site_hook.yaral) | SIEM + EDR |
| [T1547.003](https://attack.mitre.org/techniques/T1547/003/) | Direct | [Registry console sets a time provider DLL.](../google-secops-yaral/windows-endpoint/p1_time_provider_library.yaral) | SIEM + EDR |
| [T1547.004](https://attack.mitre.org/techniques/T1547/004/) | Direct | [Registry console points Winlogon Userinit at a public user path.](../google-secops-yaral/windows-endpoint/p1_winlogon_userinit.yaral) | SIEM + EDR |
| [T1547.005](https://attack.mitre.org/techniques/T1547/005/) | Direct | [Registry console writes the LSA security package list.](../google-secops-yaral/windows-endpoint/p1_lsa_security_packages.yaral) | SIEM + EDR |
| [T1550.002](https://attack.mitre.org/techniques/T1550/002/) | Partial | [An identity sensor flags pass-the-hash activity matching a successful NTLM network logon.](../google-secops-yaral/identity-saas/p1_hash_reuse_logon.yaral) | SIEM Only |
| [T1550.003](https://attack.mitre.org/techniques/T1550/003/) | Partial | [An identity sensor flags pass-the-ticket activity matching a successful Kerberos network logon.](../google-secops-yaral/identity-saas/p1_ticket_reuse_logon.yaral) | SIEM Only |
| [T1552.004](https://attack.mitre.org/techniques/T1552/004/) | Partial | [The SSH private key path is copied to temporary storage.](../google-secops-yaral/linux-macos/p1_ssh_private_key_stage.yaral) | SIEM + EDR |
| [T1556.002](https://attack.mitre.org/techniques/T1556/002/) | Partial | [Registry console writes the LSA notification package list.](../google-secops-yaral/windows-endpoint/p1_lsa_notification_packages.yaral) | SIEM + EDR |
| [T1558.005](https://attack.mitre.org/techniques/T1558/005/) | Partial | [A Kerberos file cache is copied from temporary storage to shared memory.](../google-secops-yaral/linux-macos/p1_kerberos_cache_copy.yaral) | SIEM + EDR |
| [T1567.003](https://attack.mitre.org/techniques/T1567/003/) | Direct | [DLP records delivery of sensitive content to an external text sharing site.](../google-secops-yaral/database-dlp-storage/p1_sensitive_paste_delivery.yaral) | SIEM Only |
| [T1700](https://attack.mitre.org/techniques/T1700/) | Partial | [An allowed injection verdict precedes a completed sensitive agent upload to an external destination.](../google-secops-yaral/ai-ml-threats/p1_agent_sensitive_delivery.yaral) | SIEM Only |

### Review of 545 unmapped IDs

[Review register](gap-review.csv) preserves every unmapped ID at commit 30b20bd. The [live matrix](../kill-chain/coverage.csv) remains authoritative for current coverage. The review prioritizes specificity, available telemetry and operational impact. These priorities are engineering decisions, independent of alert severity.

| Disposition | IDs | Decision |
|---|---:|---|
| Selected | 21 | A narrow behavior can be tested on the named platform. Eighteen direct attempts and three partial leads. |
| P1 | 137 | Prioritize enabling missing signals for credentials, persistence, lateral movement and exfiltration. |
| P2 | 230 | Require additional context, provenance or a baseline to separate routine activity. |
| P3 | 72 | Collection typically happens outside the monitored estate. Seek external intelligence. |
| Scope | 85 | Parent IDs need independent evidence. No credit inherited from children. |

The subsequent P1 review added partial evidence for T1550.002 and T1550.003 and direct evidence for T1537. T1055.012 still requires validated image replacement telemetry.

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

## New detections

This table records the initial 25 additions to the v20.1 audit.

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
