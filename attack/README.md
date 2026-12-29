# Enterprise ATT&CK v20.1 audit

[Matrix](../kill-chain/coverage.csv) · [Navigator](../kill-chain/navigator.json) · [Per-family mappings](families.csv) · [Before and after tags](legacy-review.csv) · [Tactics](tactics.csv)

[Repository index](../README.md#complete-rule-index) · [Deployment](#deployment) · [Remaining gaps](#remaining-gaps) · [Review history](#review-history)

## Current coverage

**564 of 706 active Enterprise IDs** have evidence across 830 detection families. Of those IDs, 183 have direct evidence and 381 have partial evidence only. The 142 unmapped IDs comprise 64 P3 and 78 parents. All P1 IDs now have at least one mapping. Check the [specialized collection requirements](#review-of-3-p1-gaps) before counting the last three as operational.

- **Direct** means the selection observes the named act or attempt. A command line indicates intent to execute. An API event can be a request. Neither guarantees success.
- **Partial** means a proxy, a vendor verdict, an ambiguous condition or only one branch matches the technique. Review the raw event. A direct family takes precedence for an exact ID.
- **Context** preserves useful monitoring without technique credit. Examples include bare IOC matches, generic policy changes, lookup services, drive letters and operational failures. The 830 families include 209 direct, 524 partial and 97 context-only. No ATT&CK ID is inferred from a filename.
- Each exact ID counts once. A child never credits its parent or siblings. Tactics overlap. Read the native rule and platform counts for each ID. EDR searches may see a subset of the original behavior. A translation cannot independently promote the SIEM family. [Pack-only counts](../kill-chain/pack-coverage.csv) and [pack layer](../kill-chain/pack-navigator.json) remain separate.

## Deployment

1. Validate the named fields in the exact parser version before enabling a rule. Check each rule’s match window and suppression settings. Distinct-count rules require stable nonempty grouping keys, event IDs and consistent original timestamps. Maintain organization boundaries.
2. For Windows audit, map the [4768](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4768) PreAuthType, [4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) LogonType and [5136](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136) class and attribute into the stated description format. Enable DC and object auditing. Validate the target user and server fields, excluding collectors. Check SSH application and actor mapping. [Okta Classic push denial](https://developer.okta.com/docs/reference/api/event-types/) differs from Identity Engine events. MailItemsAccessed counts distinct mailbox owners, not individual messages.
3. Confirm CloudTrail S3 data events, bucket-only normalization for listings, and the ExpirationDays enrichment from enabled S3 lifecycle rules. Check Azure snapshot write versus create and GCP deletion retries. Enable AAA command accounting. The webhook rule needs inspected URL paths, response status and upload size. Redact tokens at ingestion.
4. Use STRING lists ai_gateway_products, ai_direct_injection_verdicts and ai_indirect_injection_verdicts as documented in the [AI guide](../AI_ML_AUDIT.md). Populate external_repo_sensitive_upload_rules only with DLP policies that establish completed sensitive transfers to unmanaged repositories. Do not invent a default classification. Leave the rule disabled without that signal.
5. Most endpoint searches use process creation and full arguments. Literal matching can miss spacing, alternative executables, quoting or wrappers. Review command context in the secured event viewer. Never project passwords, tokens or archive passphrases into alert tables. Use one primary alert for overlapping SIEM and EDR results. Domain-wide and cross-host correlations stay SIEM-only.
6. Replay a positive, a nearby negative and threshold boundaries in each vendor console. For a count N, check N−1, N and repeats of a single ID. Confirm split accounts do not combine. Baseline a full maintenance cycle, review allowlists and record expiry. Run the [offline checks](../README.md#offline-validation) locally. The checks do not replace vendor compilers or prove sensitivity.

## Review of 146 gaps

The [register](review-146.csv) revisits 65 P3 and 81 parent IDs. The 142 deferred decisions retain their evidence requirements. Each new mapping is partial. Process arguments show attempted activity and DNS requests alone cannot establish successful discovery.

| ID | Signal | Deployment and triage |
|---|---|---|
| T1505 | [Apache module in /tmp](../google-secops-yaral/linux-macos/apache_tmp_module.yaral) | Check the effective LoadModule directive, file owner and module load. Exclude approved test servers. |
| T1547 | [OpenRC default runlevel change](../google-secops-yaral/linux-macos/web_worker_openrc_default_runlevel_add_request.yaral) | Requires a direct web worker parent. Confirm service membership and review management activity. |
| T1559 | [D-Bus transient shell request](../google-secops-yaral/linux-macos/bus_transient_shell.yaral) | Inspect unit journal and caller identity. Direct library calls bypass busctl monitoring. |
| T1590.005 | [Reverse address sweep](../google-secops-yaral/dns/reverse_inventory.yaral) | Restrict input to inbound PTR requests for owned authoritative reverse zones. Exclude recursive infrastructure and inventory scans. |

Linux rules need complete process arguments across all four formats. The DNS correlation requires canonical IPv4 reverse names, client IP and authoritative server IP. Count 128 distinct names per pair in five minutes. Load both Sigma documents together using a value_count backend. Shared resolvers can combine multiple clients, so verify source attribution and inspect responses before escalation.

## Metadata reconciliation

The [decision register](metadata-review.csv) records 51 conflicting backfills and 25 additional families, including five daily rules added during validation. Proposed IDs remain traceable. An indicator match, public hosting, repository visibility or log outage alone cannot establish adversary intent. Count only evidence in the active matrix. Legacy CVE references in the register are unverified and are not used for attribution.

AD CS web enrollment needs the same normalized CA hostname on the web target and issuing server. Check request IDs and authentication protocol manually. For GitHub web identity activity, map both CloudTrail records to the assumed session. The Atlassian sequence requires ten distinct export or search events after token creation. The network connection heuristic cannot identify an authentication protocol from destination ports alone.

## Parent technique review

The [85 decisions](parents-85.csv) credit only independent behavior. The other 81 parents remain open even where individual sub-techniques have detections.

| Parent | Observed Linux process launch | Validation |
|---|---|---|
| T1016 | Web worker requests local interface addresses | Inspect request context and exclude approved network diagnostics. |
| T1518 | Web worker invokes a dpkg listing | Confirm inventory intent and exclude management consoles. |
| T1614 | Web worker queries the configured time zone | Check for other location checks. Server time zones can differ from physical location. |
| T1546 | Git references a global hooks path under /tmp | Verify a write took place, check ownership and inspect subsequent hook execution. |

All four require complete command lines. The discovery rules require the immediate parent image in principal.process, ParentBaseFileName, SrcProcName or ParentImage. Shell intermediaries, alternate argument forms and renamed processes can bypass these narrow selections. Treat results as leads and verify process lineage before escalation.

## P3 reconnaissance

The [72 decisions](p3-72.csv) add seven partial mappings. The other 65 need external evidence of research, acquisition, creation or infrastructure control. No endpoint translations apply. A visit or DNS query alone cannot establish operator intent.

* Restrict DNS input to inbound questions on owned authoritative servers. Map client and server IPs and canonical question name. AXFR type 252 across three zones signals attempted enumeration. Check responses separately for disclosure.
* Restrict web input to owned sites. Use the trusted original client IP, host and canonical path without query strings. Replace example paths in both formats with verified local routes that return the indicated information. Require one stable path per record and exclude soft errors, redirects to login, aliases, verified bots and bulk integrations. Leave rules disabled wherever those conditions fail.
* Load both Sigma documents together using a backend supporting value_count. Alert only on the correlation. Map ClientIP and ServerIP for DNS or c-ip and cs-host for web. Compare five-minute counts by client and server with normal shared-egress traffic before enabling alerts.

| ID | Family | Distinct targets in five minutes |
|---|---|---|
| T1590.002 | [zone_transfer_sweep](../google-secops-yaral/dns/zone_transfer_sweep.yaral) | 3 authoritative zones |
| T1594 | [site_search_sweep](../google-secops-yaral/waf-load-balancer/site_search_sweep.yaral) | 40 sensitive internal-topic search paths |
| T1589.002 | [email_harvest](../google-secops-yaral/waf-load-balancer/email_harvest.yaral) | 60 staff email records |
| T1589.003 | [name_harvest](../google-secops-yaral/waf-load-balancer/name_harvest.yaral) | 60 employee name records |
| T1591.001 | [office_harvest](../google-secops-yaral/waf-load-balancer/office_harvest.yaral) | 25 office address records |
| T1591.002 | [partner_harvest](../google-secops-yaral/waf-load-balancer/partner_harvest.yaral) | 30 partner case studies |
| T1591.004 | [role_harvest](../google-secops-yaral/waf-load-balancer/role_harvest.yaral) | 40 organizational role records |

## Remaining gaps

| Investigation priority | Gap | Next evidence required |
|---|---|---|
| High | LSA Secrets beyond registry queries | Audit protected object reads and memory operations with process and token context. |
| High | Exploitation outside IIS | Correlate protocol-specific verdicts with service activity on the destination. |
| Medium | Voice phishing outside Quick Assist | Link verified calls to help desk identity resets or other remote support sessions. |
| Structural | External preparation T1587.001 and passive research T1593.003 | Enterprise sensors rarely observe adversary infrastructure. Use external reporting without assuming the absence of activity. |

All 15 tactics have some signal. Reconnaissance and Resource Development have no direct coverage. Stealth has 14 uncredited IDs and lateral movement has 2. Select work using affected assets and available sensors, not ID count alone. The coverage matrix is an inventory, not a measured detection probability.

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
| [After the 230-ID P2 review](#review-of-230-p2-gaps) | 143 | 196 | 367 | 339 |
| [After the 210-ID P2 review](#review-of-210-p2-gaps) | 155 | 208 | 343 | 363 |
| [After the 186-ID P2 review](#review-of-186-p2-gaps) | 167 | 218 | 321 | 385 |
| [After the 164-ID P2 review](#review-of-164-p2-gaps) | 175 | 230 | 301 | 405 |
| [After the 144-ID P2 review](#review-of-144-p2-gaps) | 180 | 243 | 283 | 423 |
| [After the 126-ID P2 review](#review-of-126-p2-gaps) | 183 | 255 | 268 | 438 |
| [After the 111-ID P2 review](#review-of-111-p2-gaps) | 183 | 266 | 257 | 449 |
| [After the 100-ID P2 review](#review-of-100-p2-gaps) | 183 | 275 | 248 | 458 |
| [After the 91-ID P2 review](#review-of-91-p2-gaps) | 183 | 282 | 241 | 465 |
| [After the 84-ID P2 review](#review-of-84-p2-gaps) | 183 | 288 | 235 | 471 |
| [After the 78-ID P2 review](#review-of-78-p2-gaps) | 183 | 293 | 230 | 476 |
| [After the 73-ID P2 review](#review-of-73-p2-gaps) | 183 | 297 | 226 | 480 |
| [After the 69-ID P2 review](#review-of-69-p2-gaps) | 183 | 301 | 222 | 484 |
| [After the 65-ID P2 review](#review-of-65-p2-gaps) | 183 | 305 | 218 | 488 |
| [After the 61-ID P2 review](#review-of-61-p2-gaps) | 183 | 308 | 215 | 491 |
| [After the 58-ID P2 review](#review-of-58-p2-gaps) | 183 | 311 | 212 | 494 |
| [After the 55-ID P2 review](#review-of-55-p2-gaps) | 183 | 314 | 209 | 497 |
| [After the 52-ID P2 review](#review-of-52-p2-gaps) | 183 | 317 | 206 | 500 |
| [After the 49-ID P2 review](#review-of-49-p2-gaps) | 183 | 320 | 203 | 503 |
| [After the 46-ID P2 review](#review-of-46-p2-gaps) | 183 | 323 | 200 | 506 |
| [After the 43-ID P2 review](#review-of-43-p2-gaps) | 183 | 326 | 197 | 509 |
| [After the 40-ID P2 review](#review-of-40-p2-gaps) | 183 | 329 | 194 | 512 |
| [After the 37-ID P2 review](#review-of-37-p2-gaps) | 183 | 331 | 192 | 514 |
| [After the 35-ID P2 review](#review-of-35-p2-gaps) | 183 | 333 | 190 | 516 |
| [After the 33-ID P2 review](#review-of-33-p2-gaps) | 183 | 335 | 188 | 518 |
| [After the 31-ID P2 review](#review-of-31-p2-gaps) | 183 | 337 | 186 | 520 |
| [After the 29-ID P2 review](#review-of-29-p2-gaps) | 183 | 366 | 157 | 549 |
| [After the 72-ID P3 review](#p3-reconnaissance) | 183 | 373 | 150 | 556 |
| [After the 85-parent review](#parent-technique-review) | 183 | 377 | 146 | 560 |
| [After the 146-ID review](#review-of-146-gaps) | 183 | 381 | 142 | 564 |

## Corrections and priorities

The review revised technique sets on 151 of 245 non-pack families and aligned tactic metadata across active mappings. Examples include Windows log clearing T1685.005, cloud log impairment T1685.002, firewall changes T1686 and Linux audit impairment T1685.004. Use the [current Stealth](https://attack.mitre.org/tactics/TA0005/) and [Defense Impairment](https://attack.mitre.org/tactics/TA0112/) tactics. A lookup of a dynamic DNS service cannot establish fast flux. The generic AI gateway signal cannot distinguish T1698 from T1699. Unmapped family notes explain the excluded evidence.

### Review of 29 P2 gaps

The [final register](p2-29.csv) covers all 29 IDs deferred in the [31-ID review](p2-31.csv). All are partial. Zero P2 IDs remain unmapped in the inventory. Operational coverage depends on the following prerequisites. Direct coverage stays at 183 IDs.

**Endpoint rules**. Seven Windows and Linux selections use a single process creation with hostname, executable path and full arguments. Supply Image and CommandLine to Sigma and principal.hostname, target.process.file.full_path and target.process.command_line to SecOps. Scope each query to its documented OS. Terms can occur in any order. A match shows references in the arguments and cannot prove execution of a specific API, a successful move, a hidden mount or a working legacy engine. Scripts without inline text and renamed interpreters are blind spots. Check parent, file, runtime and network evidence before escalation. Restrict access to raw arguments.

**Conditional SIEM rules**. The other 22 are custom input contracts. Do not enable them until the relevant collection and joins exist. No native parser or endpoint query is assumed to supply these facts. Use one evidence event per entity and incident with a unique opaque EvidenceId. Map EventType to metadata.product_event_type and EvidenceId to metadata.product_log_id. Map all other fields to same-named additional strings. Serialize counts as unpadded decimal strings, percentages as whole numbers and booleans as lowercase text. Route Sigma by the service named in its logsource. Keep tenant boundaries intact. Never turn missing data into a negative verdict or an unapproved change.

| Input | Evidence required before selection |
|---|---|
| ProtocolTrace | Decode a complete bidirectional session. Use independent control endpoint attribution. Calculate padding over distinct decoded frames after removing legitimate framing. Reject incomplete handshakes and truncated captures. |
| AttachmentComparison and AttachmentCluster | Use a mail sandbox and trusted reference corpus. Compare functions and execution paths for the same family. Count distinct executable builds and recipients over one day. Verify changed code independently of file metadata. |
| SandboxApiTrace, SandboxXpcTrace and SandboxProcessTrace | Correlate runtime traces inside one isolated analysis run by process identity and timestamp. Require observed calls or writes, target identity and a separate malware verdict. Preserve evidence references rather than credential contents. |
| SandboxFileTrace | Require branch tracing and file outcomes from the same ransomware run. Count unique writable files. Unmodified files alone do not demonstrate deliberate exclusion. |
| MediaRoundTrip | Join media serial and volume identity across hosts. Require task delivery, verified task consumption and matching returned result in that order. Exclude duplicate serials. |
| IntakeInspection | Join the trusted purchase manifest, physical inspection and independent confirmation by serial number before deployment. A new hardware alert alone is insufficient. |
| ExploitCorrelation | Join an independently confirmed exploit to its distinct outcome on the same target and session within five minutes. Require causal traces or a request identifier. Do not equate a scanner hit or generic crash with exploitation. For missing audit events, wait through the ingestion delay and verify sensor health. |
| RuntimeInvariant | Compare trusted input, in-process checks and committed state for one ledger revision. Require independently recorded authorization and field provenance. Never ingest financial values. |
| ResolverTrace | Require sandbox data-flow evidence linking the actual DNS response to a computed connection and a separately classified peer. Successive DNS and connection events alone are insufficient. |
| NatChangeUse | Match a new translation and established session by device, rule ID and translated tuple during the same configuration revision. Verify zone policy and approvals. |
| DevicePolicyAudit | Compare previous and current effective settings with an approved baseline on the same appliance. Require independent effective-state confirmation. Missing hardware status or a routine fallback does not establish intentional change. |
| IncidentChange | Link the original external session, service change and continuing alternate access to one confirmed intruder. Exclude responder activity. |
| ChallengeReview | Join the application sign-in, expected policy, browser consistency and challenge assessment by request. Require confirmed absence of exemptions. No challenge alone is normal for many users. |

**Validation**. Run python attack/test_p2_reviews.py --review 29. The [synthetic samples](p2-29-samples.jsonl) are positive fixtures for field mapping only. They do not test the upstream collection. Replay controls with missing fields and near-threshold counts in each console. Check five-minute grouping and 30-minute suppression by hostname or evidence ID. Keep the raw record references for triage.

| ID | Partial signal | Platforms | Validation and tuning |
|---|---|---|---|
| T1001.001 | [Repeated control frames contain mostly nonsemantic padding](../google-secops-yaral/web-proxy/padded_control_frames.yaral) | SIEM Only | Exclude documented framing and confirm decoded message boundaries. |
| T1001.003 | [A stream with a TLS preamble carries independently decoded control traffic without a valid handshake](../google-secops-yaral/web-proxy/protocol_claim_conflict.yaral) | SIEM Only | Exclude incomplete captures and approved protocol multiplexers. |
| T1027.005 | [An inbound program matches a known malicious tool after identifying markers disappeared](../google-secops-yaral/email-security/tool_markers_removed.yaral) | SIEM Only | Compare matched functions and rule out ordinary symbol stripping. |
| T1027.014 | [Delivered variants change executable code while preserving a malicious execution trace](../google-secops-yaral/email-security/mutating_mail_payload.yaral) | SIEM Only | Exclude versioned releases and confirm differences beyond metadata and packing. |
| T1027.016 | [A malicious attachment adds unreachable blocks around an unchanged execution path](../google-secops-yaral/email-security/unreachable_payload_blocks.yaral) | SIEM Only | Validate control flow and exclude compiler padding and instrumentation. |
| T1036.009 | [Python references daemonization and subprocess activity in shared memory](../google-secops-yaral/linux-macos/temporary_double_fork.yaral) | SIEM + EDR | Exclude approved daemons and verify fork and adoption history. |
| T1036.011 | [Python references a kernel worker title and shared memory](../google-secops-yaral/linux-macos/python_process_title_mask.yaral) | SIEM + EDR | Compare the original image with the live title and exclude test fixtures. |
| T1056.004 | [A sandboxed sample redirects a credential API to private executable memory during use](../google-secops-yaral/endpoint-alerts/credential_hook_trace.yaral) | SIEM Only | Exclude credential managers and security instrumentation and inspect the redirection target. |
| T1070.010 | [PowerShell references moving and launching an executable across public and temporary locations](../google-secops-yaral/windows-endpoint/public_image_relocation.yaral) | SIEM + EDR | Exclude installers and verify identical digests and the actual move direction. |
| T1092 | [A removable device carries a verified malicious task between hosts and returns a matching result](../google-secops-yaral/endpoint-alerts/removable_round_trip.yaral) | SIEM Only | Check authorized offline administration and verify ordered task and result records. |
| T1195.003 | [Independent intake inspection confirms an undocumented component before deployment](../google-secops-yaral/endpoint-alerts/hardware_receipt_discrepancy.yaral) | SIEM Only | Verify OEM substitutions and procurement records before escalation. |
| T1205.002 | [Python references raw packet filtering alongside subprocess control](../google-secops-yaral/linux-macos/python_packet_filter_listener.yaral) | SIEM + EDR | Exclude network diagnostics and confirm filter attachment and child execution. |
| T1211 | [A confirmed runtime exploit coincides with execution visible only to an independent sensor](../google-secops-yaral/endpoint-alerts/exploit_hidden_activity.yaral) | SIEM Only | Verify expected audit coverage and exclude ingestion delays. |
| T1212 | [A confirmed identity service exploit precedes a successful credential read in the same session](../google-secops-yaral/identity-saas/exploit_identity_secret_access.yaral) | SIEM Only | Exclude approved assessments and confirm audit object type without collecting secrets. |
| T1499.004 | [A confirmed exploit request precedes a crash and failed health check on its backend](../google-secops-yaral/waf-load-balancer/exploit_service_crash.yaral) | SIEM Only | Exclude deployment restarts and verify the crash trace and request timing. |
| T1559.003 | [A sandbox observes a malicious caller completing an unexpected operation through a privileged XPC service](../google-secops-yaral/endpoint-alerts/unexpected_xpc_caller.yaral) | SIEM Only | Validate the audit token and service entitlement policy and exclude vendor helpers. |
| T1560.003 | [PowerShell references collecting documents and transforming bytes into a custom binary stream](../google-secops-yaral/windows-endpoint/custom_document_container.yaral) | SIEM + EDR | Check backup software and confirm multiple documents entered the same output. |
| T1564.005 | [A volume utility references a hidden container in temporary storage](../google-secops-yaral/linux-macos/hidden_volume_open.yaral) | SIEM + EDR | Exclude authorized forensic mounts and verify the resulting device mapping. |
| T1564.010 | [A sandbox observes a command line buffer changed before a child resumes](../google-secops-yaral/endpoint-alerts/argument_buffer_rewrite.yaral) | SIEM Only | Exclude approved instrumentation and compare process creation and resume snapshots. |
| T1565.003 | [A ledger value changes inside a validated transaction before commit without an authorized mutation](../google-secops-yaral/database-dlp-storage/runtime_ledger_drift.yaral) | SIEM Only | Exclude rounding and conversion rules and reconcile immutable transaction evidence. |
| T1568.003 | [A sandbox traces a DNS answer into a computed connection destination outside the answer set](../google-secops-yaral/dns/derived_control_destination.yaral) | SIEM Only | Exclude legitimate service discovery and verify data flow and peer ownership. |
| T1599.001 | [A new unapproved translation rule admits an external session to a restricted zone](../google-secops-yaral/network-firewall/unexpected_nat_exposure.yaral) | SIEM Only | Verify emergency publishing and link the exact rule ID to the translated session. |
| T1600.001 | [A network appliance activates an unapproved key strength policy below its baseline](../google-secops-yaral/network-firewall/appliance_key_policy_regression.yaral) | SIEM Only | Verify policy versions and approved interoperability exceptions. |
| T1600.002 | [An unapproved configuration change disables healthy cryptographic hardware](../google-secops-yaral/network-firewall/appliance_hardware_policy_loss.yaral) | SIEM Only | Check maintenance and hardware failover and confirm the effective protection state. |
| T1668 | [An intruder disables the original entry service while retaining a separate session](../google-secops-yaral/network-firewall/intruder_closes_entry.yaral) | SIEM Only | Exclude incident response containment and verify both sessions belong to the same actor. |
| T1679 | [A ransomware sample deliberately skips writable system files while modifying documents](../google-secops-yaral/endpoint-alerts/selective_file_impact.yaral) | SIEM Only | Verify the exclusion branch and exclude permission failures or locked files. |
| T1687 | [A confirmed security service exploit precedes independently verified loss of protection](../google-secops-yaral/endpoint-alerts/exploit_security_failure.yaral) | SIEM Only | Exclude upgrades and verify protection state from an independent management plane. |
| T1689 | [PowerShell requests version two alongside hidden encoded execution](../google-secops-yaral/windows-endpoint/legacy_powershell_encoded.yaral) | SIEM + EDR | Check legacy automation and confirm actual engine startup and version. |
| T1696.002 | [Automated sign-in succeeds without a challenge required by site policy and with inconsistent browser signals](../google-secops-yaral/waf-load-balancer/automated_unchallenged_login.yaral) | SIEM Only | Review adaptive policy decisions and accessibility exceptions and exclude authorized tests. |

### Review of 31 P2 gaps

The [register](p2-31.csv) covers all 31 IDs deferred by the [33-ID review](p2-33.csv). Two SIEM-only selections add partial evidence. The 29 deferred at that stage needed stronger attribution. Direct coverage is unchanged.

**Collection**. Run python attack/boundary_pairs.py with a bounded batch of newline-delimited JSON on standard input. The [tool](boundary_pairs.py) buffers the batch until EOF and emits matching JSON records on standard output. Keep each complete transfer in one batch. Use independent trusted sensors on opposite sides of the monitored network segment. Do not send raw files, credentials or script bodies.

| Input | Contract |
|---|---|
| Tenant, TransferId, ObjectId, Revision, Kind | Nonempty strings identical for both observations. Use a unique ID per attempt and Kind html or file. |
| Side, Sensor | Exactly one send and one receive observation from distinct sensor IDs. |
| Timestamp | Integer Unix seconds. Receipt must follow sending by zero to 300 seconds. |
| Complete, TransformPolicy | Boolean true for complete captures and the string none for a verified no-transformation policy on both sides. Unknown policies must remain unset. |
| Digest | Lowercase SHA-256 hex over the same representation after decoding transport encoding. |
| HTML | Scripts on both sides lists the SHA-256 values of observed script bodies. Require Result delivered and MaliciousScripts on receipt from a trusted exact-hash verdict feed. Use empty arrays only for verified absence. |
| File | Require Immutable true on both sides and Result accepted on receipt. |

**Evidence**. Both cases require different digests for the same transfer. HTML additionally requires a known malicious script present only downstream. File comparison cannot distinguish tampering from corruption. Exclude legitimate transformations and inspect the evidence before attributing intent. A single endpoint cannot establish where the change occurred.

**Deployment**. Ingest output directly for Sigma. Map EventType to metadata.product_event_type, Timestamp to event time, TransferId to metadata.product_log_id and ObjectId to target.resource.name. Preserve the remaining selection fields as same-named additional strings. Isolate tenants. Validate five-minute grouping and 30-minute suppression by transfer and object. Run python attack/test_p2_reviews.py --review 31 and replay matched and negative records in the target consoles.

| ID | Partial signal | Platforms | Validation and tuning |
|---|---|---|---|
| T1565.002 | [A managed transfer accepts a different digest for the same immutable file revision without an approved transformation](../google-secops-yaral/database-dlp-storage/transfer_accepted_digest_change.yaral) | SIEM Only | Check content conversion and transfer retries and compare canonical bytes before attributing intent. |
| T1659 | [A delivered HTML response contains a known malicious script absent at the upstream boundary](../google-secops-yaral/web-proxy/proxy_added_malicious_script.yaral) | SIEM Only | Check approved edge transformations and verify the script verdict and paired captures. |

### Review of 33 P2 gaps

The [register](p2-33.csv) covers all 33 IDs deferred by the [35-ID review](p2-35.csv). Two SIEM-only selections add partial evidence. The 31 deferred at that stage required stronger attribution. Direct coverage is unchanged.

**Input**. Run python attack/proxy_windows.py START with one complete, deduplicated ten-minute batch of newline-delimited JSON on standard input. Replace START with the UTC Unix start second divisible by 600. The end is exclusive. Use a separate process per tenant and batch. The [adapter](proxy_windows.py) buffers the batch in memory. Split large feeds by stable Client and Service pairs. Verify feed completeness before running, especially for negative evidence.

Every record needs integer Timestamp in Unix seconds, Client (stable endpoint hostname), Service (canonical service hostname across aliases) and Kind. Classification comes from an independent, current feed. Leave unknown roles unset.

- **One-way communication**. Include all HTTP activity for each monitored client and service, including unrelated requests. Supply Kind http, Method, integer Status, RequestBodyBytes and ResponseBodyBytes. Assign Role confirmed_tasking only to a known command resource on a legitimate service. Use an opaque ResourceId for the exact resource. Require bodyless GETs returning nonempty 2xx responses in five distinct minutes for one resource. Any non-GET, request body or opaque traffic in the group suppresses this selection. A GET can carry return data in headers or query strings. This cannot prove one-way communication.
- **Bandwidth hijacking**. Supply Kind flow with nonoverlapping integer SentBytes and ReceivedBytes deltas per minute. Require Role residential_relay from verified relay infrastructure and Approval unapproved from policy. Exclude generic provider websites. Require traffic in both directions during five distinct minutes and at least 100 MiB each way across qualifying records. Tune LIMIT against normal bandwidth. This cannot establish unauthorized resale by itself.

**Output**. Ingest emitted JSON lines directly for Sigma. For SecOps map EventType to metadata.product_event_type, Timestamp to event time, Client to principal.hostname and Service to target.hostname. Preserve the selection fields including ActiveMinutes as same-named additional strings. Group by client and service over ten minutes with 30-minute suppression. Keep resource IDs and byte counts available for triage. Run python attack/test_p2_reviews.py --review 33 and replay both controls and matches before deployment.

| ID | Partial signal | Platforms | Validation and tuning |
|---|---|---|---|
| T1102.003 | [A client repeatedly retrieves a confirmed tasking resource on a public service without observed writes to that service](../google-secops-yaral/web-proxy/proxy_one_way_tasking.yaral) | SIEM Only | Exclude sandbox and threat research clients and confirm payload contents and visibility across service aliases. |
| T1496.002 | [A client sustains high bidirectional traffic to a confirmed residential proxy relay without authorization](../google-secops-yaral/web-proxy/proxy_unauthorized_relay_volume.yaral) | SIEM Only | Verify proxy inventory and exclude authorized bandwidth tests and investigate client process ownership. |

### Review of 35 P2 gaps

The [register](p2-35.csv) covers all 35 IDs deferred in the [37-ID review](p2-37.csv). Two SIEM-only families add partial evidence. The 33 deferred at that stage needed stronger attribution. Direct coverage is unchanged.

Both rules need enriched proxy decisions. Supply a stable endpoint hostname and a current, high-confidence intelligence match for the exact destination and campaign. Derive the infrastructure role independently of event order. Exclude expired indicators, shared-hosting ambiguity and automated analysis traffic. Scope each stream to one tenant. Missing campaign or role information is a blind spot.

- **Fallback**. A blocked tasking request precedes an allowed 2xx tasking response from another registered domain for the same client and campaign within five minutes.
- **Multi-stage**. A successful bootstrap request precedes a successful tasking request to a different registered domain under the same constraints. Require origin responses, not proxy-generated block pages or CONNECT status. Neither sequence proves a common process or command execution.
- **SecOps**. Ingest one ProxyCampaignHit per enriched transaction. The native rules correlate these events directly. Use a single matching security result per record. Normalize client names consistently and Domain to lowercase registrable domain without a trailing dot. Group by client and campaign with 30-minute suppression.
- **Sigma**. Run python attack/proxy_channels.py on enriched JSON lines in nondecreasing integer Unix seconds, using standard input and output. Route the emitted ProxyChannelPair records to both Sigma rules. The adapter keeps five minutes of state in memory and emits the most recent qualifying predecessor per role per successful tasking event. Restarting loses pending pairs. Configure downstream deduplication by client, campaign and rule.

| JSON input | UDM field | Required value |
|---|---|---|
| EventType | metadata.product_event_type | ProxyCampaignHit |
| Timestamp | metadata.event_timestamp.seconds | Unix seconds, strictly increasing within a pair |
| Client | principal.hostname | Stable endpoint identity |
| Campaign | security_result.rule_name | Campaign-specific intelligence label |
| Domain | target.hostname | Normalized registered domain |
| Action | security_result.action | BLOCK or ALLOW |
| Status | network.http.response_code | Integer 200–299 for ALLOW |
| Confidence | additional.fields["Confidence"] | high |
| Role | additional.fields["Role"] | bootstrap or tasking |

Run python attack/test_p2_reviews.py --review 35 and replay positive and negative controls in the deployment consoles. Verify domain normalization, action mapping, response provenance and suppression.

| ID | Partial signal | Platforms | Validation and tuning |
|---|---|---|---|
| T1008 | [A client reaches a second tasking domain after a blocked tasking request for the same campaign](../google-secops-yaral/web-proxy/proxy_c2_fallback.yaral) | SIEM Only | Exclude controlled replay and security crawlers and verify the block and subsequent successful response. |
| T1104 | [A client reaches a tasking domain after a successful bootstrap request for the same campaign](../google-secops-yaral/web-proxy/proxy_staged_c2.yaral) | SIEM Only | Exclude sandbox fetches and verify independent role attribution and the original session timeline. |

### Review of 37 P2 gaps

The [register](p2-37.csv) covers all IDs deferred by the [40-ID review](p2-40.csv). Two additions provide partial evidence. The 35 deferred at that stage needed stronger attribution. Direct coverage is unchanged.

- **macOS**. Collect process creation with the original executable path and endpoint hostname. Map Image to target.process.file.full_path and the endpoint to principal.hostname. Preserve the single ASCII space immediately after .pdf in the filename and rule literals. Only Downloads paths under /Users/ are targeted. SentinelOne uses a contains test for /Users/ and may also match mounted paths. Check raw sensor events before enabling. Trimming filenames defeats the rule. Verify executable identity before attributing deception.
- **Firewall**. The [adapter](firewall_sequence.py) reads newline-delimited JSON from standard input and writes candidate records to standard output. Run python attack/firewall_sequence.py with one tenant per stream. Supply Timestamp as integer Unix seconds in nondecreasing order, Sensor as a stable firewall ID, SourceIp and DestinationIp from the same side of NAT, Protocol as TCP, DestinationPort as an integer and Action as BLOCK or ALLOW. Feed all decisions, not just denials. State is in memory and resets on restart.
- **Sequence**. For one sensor and address pair, the four most recent consecutive TCP blocks must target four distinct ports. The next allowed connection must target the first port within 60 seconds of its denial. Timestamps must strictly increase. Ties, missing initial denials and other sequence lengths can cause misses. Check for approved access brokers, scanning, NAT and policy deployments. An allow decision cannot establish service access.
- **Mapping**. Use adapter output directly for Sigma. For SecOps map EventType to metadata.product_event_type, Timestamp to event time, SourceIp to principal.ip, DestinationIp and DestinationPort to target.ip and target.port. Preserve PriorAction, FinalAction, DistinctIntermediatePorts and Window as additional strings. Keep Sensor for triage. The five-minute grouping and 30-minute suppression apply after sequence detection.
- **Validation**. Run python attack/test_p2_reviews.py --review 37 and replay both matching and negative samples in each console. Include trimmed filenames, interleaved traffic and delayed firewall events.

| ID | Partial signal | Platforms | Validation and tuning |
|---|---|---|---|
| T1036.006 | [A process image under a macOS user Downloads directory ends with a PDF extension and one space](../google-secops-yaral/linux-macos/mac_download_pdf_trailing_space.yaral) | SIEM + EDR | Verify raw filename bytes and image identity and exclude approved test fixtures. |
| T1205.001 | [A previously blocked TCP port is allowed after three other distinct blocked ports in one minute](../google-secops-yaral/network-firewall/firewall_denials_then_access.yaral) | SIEM Only | Exclude approved access brokers and test scans and confirm the firewall transition and remote service activity. |

### Review of 40 P2 gaps

The [register](p2-40.csv) covers all 40 IDs deferred by the [43-ID review](p2-43.csv). Three SIEM-only selections add partial evidence. The 37 deferred at that stage required stronger attribution. Direct coverage is unchanged.

These rules select normalized records after enrichment. No endpoint process event alone establishes the required context. Map EventType to metadata.product_event_type and ActorId to principal.user.userid. Preserve remaining classification fields as same-named additional strings. Scope joins by tenant. Leave missing evidence unset. For the first two rules, require a trusted malware finding for the exact digest. A tag, version, vulnerability or low reputation score is insufficient.

- **EcsContainerStart**. Join a successful CloudTrail RunTask response to the [ECS task state change](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ecs_task_events.html) by account, region and TaskArn (target.resource.name). Verify interactive session attribution independently. Emit one record per container whose own lastStatus is RUNNING. Preserve its imageDigest as ImageDigest including the sha256 prefix. Do not mix sidecar status and another container's digest. Missing digests and scheduled service starts are blind spots.
- **WorkflowPackageInstall**. Join a human-initiated GitHub Actions workflow_dispatch run to its successful non-dry-run [pip installation report](https://pip.pypa.io/en/stable/reference/installation-report/). Map RunId to metadata.product_log_id. Match the selected package and version to a requested wheel in the same run attempt and job. Require the downloaded wheel SHA-256 from archive metadata and exclude source builds, transitive dependencies and cache entries without matching provenance. A dispatch event alone does not establish human action. Installation does not prove library execution.
- **EdgeRequest**. Map Cloudflare RayID to metadata.product_log_id and ClientIP to principal.ip. Require login POST traffic with BotScore 1. Populate DetectionReason only for an observed [Cloudflare detection ID](https://developers.cloudflare.com/bots/additional-configurations/detection-ids/) verified to identify a header-order mismatch for the claimed browser. Set ApprovedAutomation false only after checking the allowlist. Missing detection details disable this selection. Proxies can change header order.
- **Validation**. Run python attack/test_p2_reviews.py --review 40. Replay positive records, pending containers, dry runs, missing verdicts and unrelated bot detections. Review five-minute grouping and 30-minute suppression by actor and task, actor and run, or client IP. Shared egress can merge distinct clients.

| ID | Partial signal | Platforms | Validation and tuning |
|---|---|---|---|
| T1036.012 | [Cloudflare reports automated login traffic with a header order inconsistent with the claimed browser](../google-secops-yaral/waf-load-balancer/edge_browser_header_mismatch.yaral) | SIEM Only | Exclude trusted synthetic tests and inspect intermediaries that reorder headers. |
| T1204.003 | [An interactive ECS RunTask request starts a container whose exact image digest has a malicious verdict](../google-secops-yaral/containers-kubernetes/ecs_user_malicious_image.yaral) | SIEM Only | Exclude isolated malware labs and verify the task initiator and container digest against the original finding. |
| T1204.005 | [A manually dispatched workflow installs a user-selected Python wheel with a known malicious digest](../google-secops-yaral/source-control/ci_user_malicious_wheel.yaral) | SIEM Only | Confirm the dispatch actor and installed artifact and exclude controlled package analysis. |

### Review of 43 P2 gaps

The [register](p2-43.csv) covers all 43 IDs deferred by the [46-ID review](p2-46.csv). Three signals add partial evidence. The 40 deferred at that stage required stronger attribution. Direct coverage is unchanged.

- **Windows**. Collect parent and child images on process creation. Map the immediate parent to principal.process.file.full_path, the child to target.process.file.full_path and the endpoint to principal.hostname. The selector looks for Explorer and a child path containing a backslash followed by Downloads and ending in .pdf.exe. This includes Downloads-prefixed paths and misses renamed folders. Confirm user interaction and file reputation before declaring malicious execution.
- **WirelessLease**. Join the controller success event, NAC inventory and assigned DHCP lease in the same site and client session. Require a production lease within five minutes after authentication on a corporate WLAN. Mark DeviceApproval unauthorized only for an explicit policy violation. Unknown or randomized addresses alone are insufficient. Map ClientMac and LeaseIp to principal.mac and principal.ip. Exclude isolated remediation VLANs and confirm the controller admitted the client.
- **RecaptchaAssessment**. Ingest server-side [reCAPTCHA assessment responses](https://cloud.google.com/recaptcha/docs/reference/rest/v1/projects.assessments) for challenge-enabled login keys. Verify the expected action and site, map the assessment name to metadata.product_log_id and expand each reason separately. Require a valid token, PASSED challenge, AUTOMATION reason and score of 0.0 through 0.3. Preserve the exact score as a one-decimal string without rounding higher scores down. Do not log tokens. NOCAPTCHA does not indicate a solved challenge. A passed challenge cannot distinguish a bot from human assistance.
- **Deployment**. Both central rules use EventType as metadata.product_event_type and remaining classification fields as same-named additional strings. Keep unknown fields unset. Run python attack/test_p2_reviews.py --review 43 and replay controls with benign file endings, failed authentication, guest leases and higher scores. Verify five-minute grouping and 30-minute suppression per host, client and lease, or assessment ID.

| ID | Partial signal | Platforms | Validation and tuning |
|---|---|---|---|
| T1204.002 | [Explorer launches an executable ending in .pdf.exe from a Downloads path](../google-secops-yaral/windows-endpoint/explorer_pdf_executable.yaral) | SIEM + EDR | Check download provenance and signature and exclude verified self-extracting document packages. |
| T1669 | [An unauthorized device authenticates to a corporate wireless network and receives a production address](../google-secops-yaral/network-firewall/wlan_unauthorized_client_access.yaral) | SIEM Only | Verify enrollment changes and exclude guest access and stale asset records. |
| T1696.001 | [A valid login reCAPTCHA assessment reports a passed challenge and automation with a low score](../google-secops-yaral/waf-load-balancer/recaptcha_automated_pass.yaral) | SIEM Only | Exclude sanctioned testing and check subsequent login outcomes and session behavior. |

### Review of 46 P2 gaps

The [register](p2-46.csv) records all 46 decisions from the [49-ID review](p2-49.csv) backlog. Three SIEM-only selections add partial evidence. The 43 deferred at that stage required stronger attribution. Direct coverage is unchanged.

These rules select pre-correlated events. The input schemas below require local adapters. Map EventType to metadata.product_event_type and other classification fields to same-named additional strings. Normalize booleans to lowercase strings, join within a tenant and leave missing evidence unset.

- **FirmwareBootSequence**. Use controller audit and power-on diagnostics for the same physical server and BIOS bank. Map DeviceName to principal.hostname. Pair a completed write with the first subsequent boot before any other write. Require a positive integrity failure, a confirmed boot halt and an explicit unapproved change. A timeout, missing heartbeat or live-scan mismatch alone is insufficient. Exclude recovery tests and check power or flash failures. The sequence cannot establish intent.
- **VerifiedCallReport**. Map a tenant-unique CallId to metadata.product_log_id. Join an answered inbound call to a structured employee report using the call ID and recipient. Require a claimed IT role and request for a verification code. Set SupportConfirmation to denied only when the service desk independently confirms it did not make the call. Exclude exercises explicitly. Do not ingest codes, transcripts or recordings. Caller ID alone is insufficient. Unreported calls are blind spots.
- **Stripe Connect**. Join verified [Stripe events](https://docs.stripe.com/api/events/types) by live connected account and exact destination ID. Match account.external_account.created for a bank account to the [payout](https://docs.stripe.com/api/payouts/object) destination. Require a manual payout and a positive treasury inventory decision that the beneficiary was unapproved at creation. Set BankAgeMinutes to elapsed time from bank addition to payout creation, rounded up to whole minutes, as an unpadded decimal string. Require a strictly positive interval of at most 60 minutes. Use payout.paid as EventType, PayoutId as metadata.product_log_id and ConnectedAccountId as target.resource.name. Deduplicate retries and use source timestamps even if delivery is delayed. Reconcile later failures or reversals before declaring loss. Retain opaque identifiers only.
- **Validation**. Run python attack/test_p2_reviews.py --review 46. Replay known positive cases and approved changes, unconfirmed reports, test-mode payouts and out-of-window events. Check five-minute grouping and 30-minute suppression per device, call or account and payout. Those windows apply after correlation.

| ID | Partial signal | Platforms | Validation and tuning |
|---|---|---|---|
| T1495 | [An unapproved BIOS write precedes a failed integrity check and halted boot on the same server](../google-secops-yaral/endpoint-alerts/bios_write_boot_failure.yaral) | SIEM Only | Check failed maintenance and power events and confirm the failure from an independent management controller. |
| T1598.004 | [An employee reports an inbound caller claiming IT support requested a verification code and the real support team denies the call](../google-secops-yaral/identity-saas/voice_support_code_request.yaral) | SIEM Only | Exclude authorized exercises and check outsourced support records without collecting the code. |
| T1657 | [A live manual Stripe Connect payout is marked paid to a newly added bank destination outside the approved inventory](../google-secops-yaral/identity-saas/stripe_new_bank_manual_payout.yaral) | SIEM Only | Reconcile treasury approvals and check later reversals and payout failure events before declaring loss. |

### Review of 49 P2 gaps

The [register](p2-49.csv) records all 49 IDs deferred by the [52-ID review](p2-52.csv). Three SIEM-only selections add partial evidence. The 46 deferred at that stage needed stronger attribution. Direct coverage is unchanged.

These selections require upstream correlation. Event names and status labels below are a normalization contract. Map EventType to metadata.product_event_type, DeviceName to principal.hostname and ComponentId or PortId to target.resource.name. Keep remaining fields as same-named additional strings. Scope joins to the same tenant and physical device. Leave missing approvals and incomplete inventory unknown.

- **System firmware**. For supported [Dell iDRAC BIOS live scans](https://dl.dell.com/manuals/common/dell-emc-idrac9-security-root-of-trust-bios-live-scanning.pdf), emit BiosLiveScan only for the BIOS stage. Compare a completed scan reporting an integrity mismatch to the last successful clean result on the same board. Exclude collection failures and approved updates. Investigate corruption and service history before attributing persistence.
- **Component firmware**. Emit ComponentMeasurement only for an authenticated, fresh SPDM measurement of NIC firmware. Match the component serial, model, hardware revision, release and measurement index to a trusted vendor manifest. Require an actual digest mismatch and explicit absence of an approved change. Device authentication alone is insufficient. Unsupported adapters and missing references remain blind spots.
- **Hardware additions**. Emit AccessPortObservation from a link-up, a new LLDP neighbor advertising enabled bridge capability and at least two distinct dynamic source MAC addresses learned after link-up on the same switch port within five minutes. Clear stale entries from the calculation. Serialize LearnedMacCount as an unpadded decimal string. Require a single-device port policy and a confirmed unauthorized neighbor. Exclude trunks, phones, docks and approved virtualization. Silent bridges may be missed.
- **Validation**. Run python attack/test_p2_reviews.py --review 49. Replay approved changes, collection failures, incomplete reference data and single-MAC observations alongside positive examples. Confirm five-minute grouping and 30-minute suppression per device, device and component, or switch and port. The firmware rules consume management-plane evidence unavailable in ordinary endpoint process events.

| ID | Partial signal | Platforms | Validation and tuning |
|---|---|---|---|
| T1200 | [An unauthorized bridge appears on a single-device access port with a new link and multiple learned addresses](../google-secops-yaral/network-firewall/unapproved_access_port_bridge.yaral) | SIEM Only | Check authorized docks and phones and confirm the bridge and port with site staff. |
| T1542.001 | [An out-of-band BIOS live scan reports an integrity mismatch after a clean scan without an approved update](../google-secops-yaral/endpoint-alerts/idrac_bios_live_scan_failure.yaral) | SIEM Only | Verify the iDRAC scan result and check recent BIOS maintenance and hardware faults. |
| T1542.002 | [An authenticated NIC firmware measurement differs from the approved reference for its exact hardware and release](../google-secops-yaral/endpoint-alerts/nic_firmware_measurement_drift.yaral) | SIEM Only | Check adapter replacements and OEM release variants and repeat attestation before escalation. |

### Review of 52 P2 gaps

The [register](p2-52.csv) covers all 52 IDs deferred by the [55-ID review](p2-55.csv). Three SIEM-only selections add partial evidence. The 49 deferred at that stage required stronger attribution. Direct coverage is unchanged.

- **Network boot integrity**. Both rules require an upstream verifier for [Cisco boot measurements](https://www.cisco.com/c/dam/en_us/about/doing_business/trust-center/docs/cisco-manual-device-verification-process.pdf). Emit one BootIntegrityMeasurement per device and measured stage. Map EventType to metadata.product_event_type, DeviceName to principal.hostname and remaining fields to same-named additional strings. Set ReportVerification to verified only for a fresh authenticated report. Compare MeasuredDigest (64 or 128 hexadecimal characters) to a trusted manifest for the exact model, hardware revision, release, package and stage. Mark BaselineScope exact_release only on a complete lookup. Set MeasurementStatus mismatch only for a differing digest and ChangeApproval unapproved only after checking change records. Unknown values must stay unset.
- **ROMMON**. Use BootStage ROMMON only if the platform explicitly identifies that monitor. Do not infer ROMMON from a generic bootstrap measurement. Verify maintenance history and preserve the attestation report.
- **OS image**. Use BootStage OS and require LoaderStatus match from the same boot. This excludes ambiguous loader changes. Investigate hotfixes and packaging differences. Neither rule establishes malicious modification or detects memory-only changes after boot.
- **Identity**. Ingest the [classic Defender for Identity alert](https://learn.microsoft.com/en-us/defender-for-identity/alerts-mdi-classic) through AlertInfo. Map ServiceSource to metadata.product_name, Title to security_result.rule_name and AlertId to metadata.product_log_id. Verify the exact English alert name in the tenant. This forwards a provider finding and covers only suspected Exchange account relay. It cannot confirm name poisoning, the relay transport or successful access. Deduplicate against existing incident routing.
- **Validation**. Run python attack/test_p2_reviews.py --review 52 and replay approved updates, missing baselines, matching digests and unrelated identity alerts. Verify five-minute grouping and 30-minute suppression per device or alert ID. Scope device names to one tenant.

| ID | Partial signal | Platforms | Validation and tuning |
|---|---|---|---|
| T1542.004 | [A verified network boot report shows an unexpected ROMMON measurement outside an approved change](../google-secops-yaral/network-firewall/rommon_unexpected_measurement.yaral) | SIEM Only | Verify the hardware revision and ROMMON release catalog and check recent vendor maintenance. |
| T1557.001 | [Defender for Identity reports suspected NTLM relay involving an Exchange account](../google-secops-yaral/identity-saas/mdi_exchange_relay.yaral) | SIEM Only | Check sanctioned assessments and correlate the Exchange account with authentication and directory change records. |
| T1601.001 | [A verified network boot report shows an unexpected OS image measurement for the same release while the loader matches](../google-secops-yaral/network-firewall/network_os_image_drift.yaral) | SIEM Only | Check package mode and approved hotfixes and independently compare the active image with the release manifest. |

### Review of 55 P2 gaps

The [register](p2-55.csv) records all 55 IDs deferred by the [58-ID review](p2-58.csv). Three SIEM-only selections add partial evidence. The 52 deferred at that stage needed stronger attribution. Direct coverage is unchanged.

- **SharePoint**. Map [Purview audit](https://learn.microsoft.com/en-us/purview/audit-log-activities) Operation to metadata.product_event_type, Workload to metadata.product_name and the complete ObjectId URL to target.url. The selection covers FileMalwareDetected under commercial SharePoint sites and teams using the default Shared Documents path. Custom or localized libraries need path adjustments. Verify access grants, uploader and activity before quarantine. A verdict alone cannot establish intent or execution.
- **Portal integrity**. Use a trusted external monitor. Compare each rendered password form to the approved form on the same portal and release. Resolve the action against the document base, normalize the destination origin and check identity provider approvals. Emit PortalFormComparison with PortalHost in target.hostname and the resolved ActionUrl in target.url. Strip query strings and fragments. Do not submit credentials. Require an explicit unapproved external origin. This misses same-origin collection and script-only interception.
- **Network OS**. Emit NetworkDeviceBoot only after verifying the active image digest independently of CLI version text. Map DeviceName to principal.hostname and ActiveImageSHA256 to target.file.sha256. Compare the verified image with the last verified boot and the minimum approved release for that hardware and train using vendor release ordering. Require a downgrade below the floor with no authorized change. Unknown or incomparable releases must stay unclassified. Verify recovery and failover records.
- **Deployment**. For the last two selections, map EventType to metadata.product_event_type and preserve other classification fields as same-named additional strings. Scope joins by tenant and asset. Missing inventory or approval data must not become unapproved. Run python attack/test_p2_reviews.py --review 55 and replay both positive and negative cases in the target consoles. Confirm five-minute grouping and 30-minute suppression by object URL, portal or device.

| ID | Partial signal | Platforms | Validation and tuning |
|---|---|---|---|
| T1056.003 | [An externally monitored login page changes its password form to post to an unapproved external origin](../google-secops-yaral/waf-load-balancer/portal_password_action_drift.yaral) | SIEM Only | Verify identity provider migrations and compare the rendered form against the approved release. |
| T1080 | [SharePoint detects malware in a site or team shared document library](../google-secops-yaral/identity-saas/sharepoint_shared_library_malware.yaral) | SIEM Only | Exclude controlled malware tests and verify permissions and file activity before quarantine. |
| T1601.002 | [A network device boots an older verified OS image below the approved release floor without a change approval](../google-secops-yaral/network-firewall/network_os_unapproved_rollback.yaral) | SIEM Only | Check emergency recovery records and verify release ordering against the vendor catalog. |

### Review of 58 P2 gaps

The [register](p2-58.csv) covers all IDs deferred in the [61-ID review](p2-61.csv). Three SIEM-only selections add partial evidence. The 55 deferred at that stage needed further corroboration. Direct coverage is unchanged.

These rules require normalized records and site-specific enrichment. Map EventType to metadata.product_event_type and other fields to additional strings unless specified below. Isolate tenants and leave unknown approvals unset.

- **SNMP**. Emit SnmpSession per [Zeek SNMP session](https://docs.zeek.org/en/current/scripts/base/protocols/snmp/main.zeek.html). Map id.orig_h and id.resp_h to principal.ip and target.ip. Classify the target from inventory and check the manager against authorized source and device pairs. Serialize counters as unpadded decimal strings. The initial thresholds count variable bindings, with at least 10 in bulk requests and 1,000 in responses. Tune by device class. Encrypted payloads and walks split across sessions may be missed. Counts cannot prove a complete MIB dump. Exclude community strings from alerts.
- **GitHub Actions**. Emit ActionsJobExecution per executed step. Map RunId to metadata.product_log_id and Repository to target.resource.name. Join the event, repository, run attempt, job and exact revision. Require a [privileged pull request workflow](https://docs.github.com/en/actions/reference/security/secure-use), a checkout matching an untrusted fork head and step evidence that a script changed in that revision ran with effective contents write permission before approval. Check approvals at execution time. A checkout or workflow definition alone is insufficient. Do not ingest tokens or secrets.
- **Public homepage**. Emit PublicPageComparison for the same canonical public homepage and locale from two independent external probes within five minutes. Require both HTTP 200 responses to yield the same lowercase SHA-256 digest of normalized visible text after excluding dynamic regions. Map Hostname to target.hostname. Set ProbeAgreement to independent_match only after this comparison. Compare the digest to the approved release manifest and check change authorization. Lowercase and trim the first visible main heading for Headline. Only explicit English takeover messages match. Image-only changes and localized messages are blind spots.
- **Validation**. Run python attack/test_p2_reviews.py --review 58. Replay both sides of the count thresholds, approved workflows and maintenance pages. Check five-minute grouping and 30-minute suppression per manager and device, run and repository, or hostname.

| ID | Partial signal | Platforms | Validation and tuning |
|---|---|---|---|
| T1491.002 | [Independent public probes observe the same unauthorized homepage replacement with a takeover message](../google-secops-yaral/waf-load-balancer/public_homepage_takeover.yaral) | SIEM Only | Check authorized campaigns and maintenance pages and compare origin and edge responses. |
| T1602.001 | [Zeek observes a large SNMP bulk read from an unapproved manager to a network device](../google-secops-yaral/network-firewall/snmp_unapproved_bulk_read.yaral) | SIEM Only | Check discovery jobs and inventory freshness and verify returned object identifiers. |
| T1677 | [A privileged GitHub Actions job executes a build script changed in an untrusted fork before approval](../google-secops-yaral/source-control/actions_fork_privileged_build.yaral) | SIEM Only | Verify the exact executed revision and review trusted bot and maintenance exceptions. |

### Review of 61 P2 gaps

The [register](p2-61.csv) covers all 61 IDs deferred in the [65-ID review](p2-65.csv). Three SIEM-only selections provide partial evidence. The 58 deferred at that stage needed stronger attribution. Direct coverage is unchanged.

Map EventType or eventName to metadata.product_event_type. Preserve remaining classification fields as same-named additional strings. Scope joins to the same tenant and event time. Leave unknown classifications unset.

- **Attachment signature**. Join delivered inbound mail and PE analysis using the original attachment digest. Map MessageId to metadata.product_log_id and AttachmentSHA256 to target.file.sha256. Emit MailAttachmentAnalysis with PublisherClaim allowlisted only if the claimed publisher matches a protected identity. Require an embedded signature with a verified digest mismatch. Missing signatures, expired certificates and untrusted chains alone do not qualify. The signature status comes from gateway inspection, independent of endpoint execution.
- **Wireless**. Emit WirelessAssociation for an observed association with a known managed client. Map ClientMac to principal.mac and BSSID to target.mac in colon-separated format. Join the exact SSID and site to the expected security mode and radio inventory. Require a confirmed unauthorized BSSID and open security where enterprise authentication is expected. A probe, inventory miss or guest SSID alone is insufficient. Association does not prove credential capture.
- **Dashboard**. Use [CloudWatch read management events](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/logging_cw_api_calls.html) with product AWS CloudTrail. Map userIdentity.arn to principal.user.userid and requestParameters.dashboardName to target.resource.name. Preserve eventSource, userIdentity.type and sessionCredentialFromConsole as strings. Derive ReadResult success only from a completed GetDashboard event without an error. Target commercial AWS root sessions only. Console credentials may also be used by an external client, so confirm interactive activity before attributing GUI discovery.
- **Validation**. Run python attack/test_p2_reviews.py --review 61. Replay valid signatures, authorized radios and failed dashboard reads alongside positive samples. Verify five-minute grouping and 30-minute suppression by digest and message, radio and client, or actor and dashboard.

| ID | Partial signal | Platforms | Validation and tuning |
|---|---|---|---|
| T1036.001 | [A delivered inbound executable claims a trusted publisher but fails the Authenticode digest check](../google-secops-yaral/email-security/mail_pe_signature_mismatch.yaral) | SIEM Only | Exclude transport corruption and approved repackaging and independently verify the attachment bytes. |
| T1538 | [CloudTrail records a successful CloudWatch dashboard read using root console session credentials](../google-secops-yaral/cloud-infrastructure/root_console_dashboard_read.yaral) | SIEM Only | Check emergency access tickets and verify the session source and dashboard sensitivity. |
| T1557.004 | [A managed client associates with an unauthorized open access point advertising an enterprise protected SSID](../google-secops-yaral/network-firewall/wireless_cloned_ssid.yaral) | SIEM Only | Validate controller inventory and exclude temporary migration networks and approved wireless tests. |

### Review of 65 P2 gaps

The [register](p2-65.csv) records all IDs deferred in the [69-ID review](p2-69.csv). Four SIEM-only selections add partial evidence. The 61 deferred at that stage needed stronger evidence. Direct coverage is unchanged.

All four require upstream joins. Scope each join to a tenant. Map EventType to metadata.product_event_type and remaining fields to same-named additional strings unless specified below. Do not substitute default values for missing evidence.

- **Shield**. Use the [vector mapping](#review-of-69-p2-gaps) with an overlapping five-minute interval in the same account and region. Retain AttackId and ResourceArn. Use unpadded decimal strings for positive counters. Traffic coinciding with drops does not establish causality.
- **Operating system**. For SYN_FLOOD on an elastic_ip, resolve the historical association to a directly exposed Linux host. Set AddressBinding to direct_linux_host only for a verified direct mapping. Populate TCPReqQFullDropDelta from the increase in TcpExt TCPReqQFullDrop during the interval. Discard resets, missing samples and ambiguous NAT mappings. This host-wide counter cannot attribute a particular listener. SYN cookies may prevent drops. The endpoint counter alone cannot identify the Shield vector.
- **Service**. For REQUEST_FLOOD on an application_load_balancer, join the [CloudWatch RejectedConnectionCount](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-cloudwatch-metrics.html) Sum for the same LoadBalancer dimension. This identifies capacity rejections independently of route cost or worker exhaustion.
- **Teams**. Normalize [Defender MessageEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-messageevents-table) with vendor Microsoft and TeamsMessageId in metadata.product_log_id. Set SenderScope from verified sender and recipient tenant identities. An external thread alone is insufficient. Normalize a correlated phishing verdict to ThreatTypes Phish. Join the exact message link to the sandbox form.
- **Email**. Emit MailAttachmentAnalysis for each rendered HTML attachment. Map MessageId to metadata.product_log_id and AttachmentSHA256 to target.file.sha256. Count distinct envelope recipients across the message. Confirm a password field and external POST destination on the same form.
- **Both lures**. Map the resolved HTTP or HTTPS FormActionUrl to target.url and require independent evidence for ActionTrust untrusted. Exclude known identity services and simulations. Do not collect credentials. Neither selection establishes submission.
- **Validation**. Run python attack/test_p2_reviews.py --review 65. Replay matching and negative records including zero counters, internal senders and blocked mail. Verify five-minute grouping and 30-minute suppression per attack and resource or message.

| ID | Partial signal | Platforms | Validation and tuning |
|---|---|---|---|
| T1499.001 | [A Shield SYN flood coincides with TCP request queue drops on the directly addressed Linux server](../google-secops-yaral/network-firewall/shield_syn_queue_drops.yaral) | SIEM Only | Check listener sizing and planned tests and validate the historic public IP association. |
| T1499.002 | [A Shield request flood overlaps connection limit rejections on the same Application Load Balancer](../google-secops-yaral/waf-load-balancer/shield_alb_connection_limit.yaral) | SIEM Only | Exclude load tests and verify the CloudWatch dimension and rejection timeline. |
| T1598.001 | [A delivered external Teams message classified as phishing links to a password form with an untrusted submission destination](../google-secops-yaral/identity-saas/teams_external_password_lure.yaral) | SIEM Only | Exclude sanctioned exercises and verify sender tenant and the final form destination. |
| T1598.002 | [A delivered HTML attachment addressed to one recipient contains a password form posting to an untrusted external destination](../google-secops-yaral/email-security/mail_html_password_post.yaral) | SIEM Only | Exclude authorized training and verify the attachment hash and form destination. |

### Review of 69 P2 gaps

The [register](p2-69.csv) covers all IDs deferred by the [73-ID review](p2-73.csv). Four partial mappings use central telemetry. The 65 deferred at that stage lacked sufficient evidence. Direct coverage is unchanged.

These selections require normalized events. Map EventType to metadata.product_event_type and all fields below to same-named additional string fields unless a mapping is specified. Scope joins to one tenant. Leave unknown values unset.

- **AWS Shield**. Flatten [DescribeAttack details](https://docs.aws.amazon.com/waf/latest/DDOSAPIReference/API_AttackDetail.html) by SubResources[].AttackVectors[]. Use [VectorType](https://docs.aws.amazon.com/waf/latest/DDOSAPIReference/API_AttackVectorDescription.html) from each vector. Emit ShieldAttackVector with vendor AWS. Map AttackId to metadata.product_log_id and ResourceArn to target.resource.name. Deduplicate polling by attack, resource and vector. DNS_REFLECTION indicates a provider classification, not a confirmed outage.
- **Application exhaustion**. For REQUEST_FLOOD join route and worker metrics to the same Shield resource and overlapping five-minute interval. Only enrich when the route maps to the affected worker pool. Suggested starting thresholds are RouteCost high for a profiled expensive handler, RouteRate surge for at least five times its normal same-hour request rate, and WorkerPool saturated for sustained utilization above 95 percent with queued work. Require a nonzero baseline. Recheck on later polls before deduplication if metrics were unavailable.
- **Fast flux**. Emit DnsAnswerWindow per normalized QueryName (target.hostname) and resolver every ten minutes. Use Window 10m and RecordType A. Deduplicate repeated answers, ignore ordering and count changes between consecutive address sets. Require at least four changes, 20 distinct addresses and five origin ASNs with a maximum original TTL of 1–60 seconds. Use unpadded decimal strings for ChangedSets, DistinctIPs, DistinctASNs and MaxTTL. Set ProviderClass to non_cdn only after provider classification. Exclude partial windows and incomplete ASN data. This cannot establish command traffic.
- **Spearphishing link**. Emit MailLinkAnalysis per delivered message and analyzed link. Map MessageId to metadata.product_log_id and LandingUrl to target.url. Count unique envelope recipients across the entire message. Require a rendered password form whose POST destination is on a different registrable domain from the landing page and independently rated untrusted. Exclude legitimate identity redirects. The signal cannot confirm submission or sender intent.
- **Validation**. Run python attack/test_p2_reviews.py --review 69. Replay positive records and controls including ordinary DNS rotation, a healthy worker pool and trusted form actions. Test five-minute grouping and 30-minute suppression by attack and resource, domain or message before enabling alerts.

| ID | Partial signal | Platforms | Validation and tuning |
|---|---|---|---|
| T1498.002 | [AWS Shield identifies a DNS reflection vector against a protected resource](../google-secops-yaral/network-firewall/shield_dns_reflection.yaral) | SIEM Only | Exclude coordinated resilience tests and validate inbound packet rates and mitigation status. |
| T1499.003 | [A Shield request flood coincides with a surge on a costly route and application worker saturation](../google-secops-yaral/waf-load-balancer/shield_costly_route_flood.yaral) | SIEM Only | Check releases and flash crowds and confirm the route consumed the affected workers. |
| T1568.001 | [Short lived DNS answers rotate across many addresses and networks in ten minutes outside known delivery providers](../google-secops-yaral/dns/dns_rapid_asn_rotation.yaral) | SIEM Only | Review CDN inventory and exclude authorized global traffic management and verify client connections. |
| T1598.003 | [An inbound email delivered to one recipient links to a password form posting to a different untrusted domain](../google-secops-yaral/email-security/mail_external_password_form.yaral) | SIEM Only | Exclude authorized simulations and federated login services and verify the rendered form and recipient scope. |

### Review of 73 P2 gaps

The [register](p2-73.csv) covers every ID deferred in the [78-ID review](p2-78.csv). Four SIEM-only families add partial evidence. The 69 deferred at that stage required additional evidence. No endpoint query can reproduce the required central observations.

These are normalized selections. Map Sigma EventType to metadata.product_event_type. Unless specified below, map each remaining field to a same-named UDM additional string. Do not infer negative approvals or reputation from missing data.

- **Shortcut attachment**. Emit InboundAttachmentDetonation only for inbound mail. Link a parsed LNK IconLocation HTTP or HTTPS URL to the specific icon download in the sandbox. Map the URL to target.url and the returned ChildSHA256 to target.file.sha256. Verify the PE format from file bytes. Ordinary icon libraries may also be PE files. A sandbox fetch does not prove execution on a workstation.
- **Domain fronting**. Build DecryptedCdnRequest only from the same TLS connection and HTTP transaction on a known CDN. Normalize SNI and Authority to lowercase hostnames without ports, compare their registrable domains using a current public suffix list, and set NameRelation to different_registered_domains only on mismatch. Map Authority to target.hostname and ClientIp to principal.ip. Require an explicitly trusted SNI, current malicious authority verdict, confirmed absence of connection reuse and a 2xx response. Exclude approved aliases. Encrypted or unpaired requests are blind spots.
- **Confluence**. Normalize a [Data Center audit](https://confluence.atlassian.com/conf84/audit-log-events-in-confluence-1255448975.html) space export action to Space export with product Confluence. Map ActorId to principal.user.userid and SpaceKey to target.resource.name. Join the space classification and approved exporter inventory by site, space and actor. An audit event alone cannot prove a completed download.
- **Impersonation**. Use Microsoft [EmailEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailevents-table) from Defender XDR. Expand detection methods into individual verdicts paired with their threat types, normalizing user impersonation to Impersonation user. Preserve original inbox delivery and map NetworkMessageId to metadata.product_log_id and RecipientEmailAddress to target.user.email_addresses. Check later remediation. Successful delivery does not establish user interaction.
- **Validation**. Run python attack/test_p2_reviews.py --review 73. Replay each selection and negative control after adapting the fields in your tenant. Check five-minute grouping and 30-minute suppression per child digest, client and authority, actor and space, or message and recipient.

| ID | Partial signal | Platforms | Validation and tuning |
|---|---|---|---|
| T1027.012 | [An inbound shortcut icon fetch returns a portable executable during attachment analysis](../google-secops-yaral/email-security/mail_lnk_icon_pe.yaral) | SIEM Only | Exclude approved shortcut packages and inspect the returned PE and shortcut target. |
| T1090.004 | [A successful CDN request pairs a trusted TLS name with a malicious HTTP authority in a different registered domain](../google-secops-yaral/web-proxy/cdn_fronted_request.yaral) | SIEM Only | Exclude sanctioned aliases and HTTP connection reuse and confirm the inner host verdict. |
| T1213.001 | [Confluence records a restricted space export by an actor outside the approved exporter inventory](../google-secops-yaral/identity-saas/restricted_space_export.yaral) | SIEM Only | Verify migration tickets and review service accounts and the actual export result. |
| T1684.001 | [Defender reports an inbound phishing message delivered to the inbox with a user impersonation verdict](../google-secops-yaral/email-security/delivered_user_impersonation.yaral) | SIEM Only | Exclude phishing simulations and verify sender identity and post-delivery remediation. |

### Review of 78 P2 gaps

The [register](p2-78.csv) covers all 78 IDs deferred in the [84-ID review](p2-84.csv). Five additions provide partial evidence. The 73 deferred at that stage needed stronger telemetry. Direct coverage is unchanged.

- **Windows** requires PowerShell process starts with hostname, executable path and complete arguments. Terms match in any order within one process event. Verify the actual alphabet or RSA operation and its connection to received commands. Standard Base64 implementations can also use six-bit shifts. Script files, encoded arguments and PowerShell Core are blind spots.
- **Mail sandbox** requires a custom adapter. Emit one InboundAttachmentDetonation event per child download observed during isolated analysis of an inbound attachment. Derive ParentMime from the original attachment, not an embedded page. Populate ChildOrigin from the observed URL scheme, ChildAction from browser telemetry and ChildFormat from the reconstructed file bytes. Map all four to additional fields. Put the child digest in target.file.sha256 and Sigma ChildSHA256. Never combine properties from unrelated downloads. The detections cover blob downloads of PE files only. They cannot establish delivery or user execution.
- **Teams** uses [Microsoft Graph activity logs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs) for the [chat export endpoint](https://learn.microsoft.com/en-us/graph/api/chats-getallmessages?view=graph-rest-1.0). Set vendor Microsoft and product event type MicrosoftGraphActivityLogs. Map AppId to principal.application, RequestUri to target.url, RequestMethod and ResponseStatusCode to HTTP method and response code. Preserve ResponseSizeBytes as a decimal additional field and a number in Sigma. Set ExportApproval to unapproved only after a successful tenant and AppId lookup against a complete approval inventory. Leave missing or unknown identities unclassified. The 100,000-byte threshold is a starting point per response. Smaller pages, national clouds and beta paths are outside scope.
- **Validation**. Run python attack/test_p2_reviews.py --review 78. Replay controls with a missing argument, a non-executable blob, an approved client and a 99,999-byte response. Verify the five-minute grouping and 30-minute suppression per host, child digest or application. Scope approval and grouping to one tenant per deployment.

| ID | Partial signal | Platforms | Validation and tuning |
|---|---|---|---|
| T1027.006 | [An inbound HTML attachment produces a PE download from a locally constructed blob in detonation](../google-secops-yaral/email-security/html_blob_executable.yaral) | SIEM Only | Exclude approved packaging demos and verify the reconstructed file and message delivery. |
| T1027.017 | [An inbound SVG attachment produces a PE download from a locally constructed blob in detonation](../google-secops-yaral/email-security/svg_blob_executable.yaral) | SIEM Only | Exclude controlled exercises and inspect embedded scripts and reconstructed bytes. |
| T1132.002 | [PowerShell references TCP access and six-bit symbol reconstruction alongside dynamic execution](../google-secops-yaral/windows-endpoint/tcp_symbol_remap.yaral) | SIEM + EDR | Exclude encoding tests and confirm the alphabet is nonstandard and applied to received bytes. |
| T1213.005 | [A nonapproved application receives a large successful Microsoft Graph response from the Teams chat export endpoint](../google-secops-yaral/identity-saas/teams_bulk_chat_read.yaral) | SIEM Only | Verify the application owner and consent and exclude sanctioned migration and compliance services. |
| T1573.002 | [PowerShell references TCP access and bidirectional RSA transforms alongside dynamic evaluation](../google-secops-yaral/windows-endpoint/rsa_socket_tasking.yaral) | SIEM + EDR | Exclude approved secure administration and verify RSA protects task traffic rather than an unrelated key. |

### Review of 84 P2 gaps

The [register](p2-84.csv) covers all IDs deferred in the [91-ID review](p2-91.csv). Six have partial evidence. The validation column identifies the evidence needed for the 78 IDs deferred at that stage. Direct coverage is unchanged.

- **Windows** requires PowerShell process starts with hostname, image path and full arguments. The terms must occur in a single event but can occur in any order. Confirm data flow through network or script traces. PowerShell Core, encoded arguments and scripts without inline content are blind spots. The paste rule covers one provider. Corporate proxies and AES usage alone are insufficient.
- **AWS** requires successful CloudTrail RunInstances responses. Emit one event per returned instance ID, mapped to target.resource.name and Sigma instanceId. Set product to AWS CloudTrail and product event type to eventName. Preserve eventSource and [userIdentity.type](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html) as additional fields. Enrich regionHistory with unused only for an account and region with complete prior inventory, no previous workloads in your baseline and no approved rollout. Leave unknown regions unclassified. This selection covers root only.
- **Salesforce** requires [ReportEvent](https://developer.salesforce.com/docs/platform/field-reference/references/field-reference/salesforce-field-reference-reportevent.html) with a populated export format, email header and at least 10,000 processed rows per event. Use vendor Salesforce and event type ReportEvent. Map UserId to principal.user.userid. Preserve ExportFileFormat, ColumnHeaders and decimal RowsProcessed as additional strings. Sigma needs numeric rows. Drop placeholder formats and avoid summing repeated execution records. Tune the threshold to the organization.
- **Mail** requires an inbound gateway adapter for [olevba](https://github.com/decalage2/oletools/blob/master/oletools/olevba.py). Emit product olevba and type InboundAttachment with one finding per attachment. Map the VBA Stomping keyword to security_result.rule_name and the attachment digest to target.file.sha256. Sigma uses EventType, Keyword and SHA256. This covers gateway analysis only. A mismatch does not prove macro execution.
- **Validation**. Run python attack/test_p2_reviews.py --review 84. Replay matches and controls including missing region history, a 9,999-row export, benign macro findings and incomplete command lines. Verify the five-minute grouping and 30-minute suppression per host, instance, user or digest in the target console.

| ID | Partial signal | Platforms | Validation and tuning |
|---|---|---|---|
| T1090.002 | [PowerShell references an explicit HTTP proxy alongside download and upload calls and evaluation](../google-secops-yaral/windows-endpoint/explicit_proxy_tasking.yaral) | SIEM + EDR | Exclude managed proxy scripts and confirm the relay is external and carried the tasking. |
| T1102.001 | [PowerShell references a raw paste lookup alongside TCP connection and dynamic execution](../google-secops-yaral/windows-endpoint/paste_endpoint_lookup.yaral) | SIEM + EDR | Exclude test harnesses and confirm the paste returned the actual connection destination. |
| T1213.004 | [Salesforce records an export with an email column and at least 10000 rows processed](../google-secops-yaral/identity-saas/crm_bulk_email_export.yaral) | SIEM Only | Baseline scheduled exports and confirm report scope and actual rows delivered. |
| T1535 | [CloudTrail records a root EC2 launch with an instance ID in an account region classified as unused](../google-secops-yaral/cloud-infrastructure/root_unused_region_launch.yaral) | SIEM Only | Check regional rollout approvals and policy freshness and confirm the instance state. |
| T1564.007 | [An inbound Office attachment has an olevba VBA Stomping finding](../google-secops-yaral/email-security/mail_vba_stomping.yaral) | SIEM Only | Exclude known compiler artifacts and review the compiled macro and delivery outcome. |
| T1573.001 | [PowerShell references TCP communication and AES transforms alongside dynamic evaluation](../google-secops-yaral/windows-endpoint/aes_stream_tasking.yaral) | SIEM + EDR | Exclude approved diagnostics and verify AES transforms operate on the socket data. |

### Review of 91 P2 gaps

The [register](p2-91.csv) covers every ID deferred in the [100-ID review](p2-100.csv). Seven additions provide partial evidence. The 84 deferred at that stage needed stronger telemetry. Direct coverage is unchanged.

- **Windows** requires PowerShell process starts with hostname, image path and full arguments. All terms must appear in one event. Terms can occur in any order, including inside quoted text. Confirm the data flow before assigning intent. Script files, encoded arguments and PowerShell Core can bypass these selections. Keep full command lines in restricted source logs.
- **Twilio Verify** requires API error logs with [Fraud Guard code 60410](https://www.twilio.com/docs/api/errors/60410). Normalize vendor and product to Twilio and Verify, the error code to metadata.product_event_type and the service SID to target.resource.name. For Sigma supply numeric code and a populated ServiceSid. Enrich from request context if needed. A prefix block indicates suspected abuse. Check verification volume and billed sends separately. No endpoint translation applies.
- **Validation**. Run python attack/test_p2_reviews.py --review 91. Replay one matching and one incomplete event per family. For Twilio use a different error code and a missing service SID as negative controls. Check the 30-minute suppression window per host or service before deployment.

| ID | Partial signal | Platforms | Validation and tuning |
|---|---|---|---|
| T1001.002 | [PowerShell combines downloaded data with bitmap bit extraction and dynamic execution](../google-secops-yaral/windows-endpoint/bitmap_channel_decode.yaral) | SIEM + EDR | Exclude image analysis labs and verify the downloaded bitmap and decoded instructions. |
| T1071.002 | [PowerShell references FTP downloads and uploads alongside dynamic execution and a sleep interval](../google-secops-yaral/windows-endpoint/ftp_command_poll.yaral) | SIEM + EDR | Exclude managed transfer agents and verify FTP commands and repeated traffic to the same peer. |
| T1071.003 | [PowerShell combines an IMAP message body fetch with decoding and dynamic execution](../google-secops-yaral/windows-endpoint/imap_command_fetch.yaral) | SIEM + EDR | Exclude mail security tests and confirm mailbox access and message to process data flow. |
| T1091 | [PowerShell references USB partitions and executable copying alongside shortcut creation](../google-secops-yaral/windows-endpoint/usb_shortcut_replication.yaral) | SIEM + EDR | Exclude approved media builders and verify writes and shortcut targets on the same USB volume. |
| T1132.001 | [PowerShell combines TCP stream access with Base64 conversion in both directions and dynamic execution](../google-secops-yaral/windows-endpoint/tcp_encoded_command_loop.yaral) | SIEM + EDR | Exclude approved diagnostic agents and verify encoded requests and responses in the same stream. |
| T1480.001 | [PowerShell references the user domain alongside key derivation and in-memory assembly loading](../google-secops-yaral/windows-endpoint/domain_bound_decryption.yaral) | SIEM + EDR | Exclude enterprise licensing and confirm the domain actually contributes to the decryption key. |
| T1496.003 | [Twilio Verify reports a Fraud Guard SMS prefix block](../google-secops-yaral/identity-saas/verify_fraud_guard_block.yaral) | SIEM Only | Exclude controlled enrollment tests and check destination concentration and billable sends. |

### Review of 100 P2 gaps

The [decision register](p2-100.csv) covers every ID deferred in the [111-ID review](p2-111.csv). Nine additions give partial visibility. The 91 deferred at that stage required stronger evidence. Direct coverage is unchanged.

Windows rules require full PowerShell arguments, executable path and hostname. They look for terms in the same process event regardless of order. A match cannot establish data flow, successful execution or intent. Encoded commands, script files without inline text and PowerShell Core are blind spots. Resolve removable drives against device inventory and verify file activity in the indicated direction. A removable volume alone does not prove USB use.

Cisco requires configuration change logging. Map CFGLOG_LOGGEDCMD to metadata.product_event_type, the device to principal.hostname and the command message to metadata.description. Normalize spacing and retain the logged command prefix. The rule covers the explicit TFTP form only. A configuration request does not prove a reboot.

Run python attack/test_p2_reviews.py --review 100 before deployment. Replay matched events, commands missing one term and Cisco removal commands in the target consoles. Review the 30-minute per-host suppression window for busy devices.

| ID | Partial signal | Platforms | Validation and tuning |
|---|---|---|---|
| T1025 | [PowerShell queries removable volumes and references copying Word documents into temporary storage](../google-secops-yaral/windows-endpoint/removable_document_stage.yaral) | SIEM + EDR | Exclude managed imports and verify source volume identity and actual reads. |
| T1027.009 | [PowerShell references reading assembly resource bytes and loading an assembly](../google-secops-yaral/windows-endpoint/embedded_resource_load.yaral) | SIEM + EDR | Exclude approved application bootstrappers and inspect resource bytes and runtime module loads. |
| T1027.018 | [PowerShell references two zero width characters alongside decoding and dynamic execution](../google-secops-yaral/windows-endpoint/zero_width_decode.yaral) | SIEM + EDR | Exclude encoding tests and verify character use and decoded script content. |
| T1036.010 | [PowerShell references creating an administrator lookalike and changing local administrator membership](../google-secops-yaral/windows-endpoint/lookalike_admin_creation.yaral) | SIEM + EDR | Check approved recovery accounts and confirm the exact new name and group member SID. |
| T1052.001 | [PowerShell combines USB disk and partition discovery with an archive copy request](../google-secops-yaral/windows-endpoint/archive_to_removable.yaral) | SIEM + EDR | Exclude backup workflows and verify USB bus type and destination writes before declaring exfiltration. |
| T1187 | [PowerShell references saving a shortcut with a WebDAV icon path](../google-secops-yaral/windows-endpoint/webdav_shortcut_icon.yaral) | SIEM + EDR | Exclude managed shortcuts and verify destination ownership and outbound authentication. |
| T1491.001 | [PowerShell references a decryption themed wallpaper change and desktop refresh](../google-secops-yaral/windows-endpoint/ransom_wallpaper_change.yaral) | SIEM + EDR | Exclude response drills and verify the image contents and effective desktop change. |
| T1542.005 | [Cisco IOS records a request to configure a TFTP boot image](../google-secops-yaral/network-firewall/ios_tftp_boot.yaral) | SIEM Only | Allow approved recovery servers during maintenance and check saved boot order and loaded image identity. |
| T1564.012 | [PowerShell combines Defender path exclusion discovery with an executable download request](../google-secops-yaral/windows-endpoint/excluded_path_download.yaral) | SIEM + EDR | Exclude approved provisioning and compare the actual written path to effective exclusions. |

### Review of 111 P2 gaps

The [register](p2-111.csv) records all 111 decisions. Eleven signals add partial coverage. The other 100 at that stage needed stronger evidence. Verify field mappings before deployment.

Five daily intelligence families also entered the inventory. ONLYOFFICE and GeoServer provide partial T1190 evidence, Chromium partial T1203 and SonicWall partial T1133. Check Point egress remains context only because the correlation lacks exploit evidence. These mappings do not confirm any specific CVE.

- Windows requires process creation, full arguments and hostname. The DDE rule also needs an immediate Office parent. Confirm the resulting rename, file identity, module load, DDE exchange or actual file growth before escalation.
- Map [Defender UrlClickEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-urlclickevents-table) Workload, ThreatTypes and ActionType to target.application, security_result.rule_name and security_result.action_details. Normalize individual verdicts, AccountUpn to principal.user.userid, ReportId to metadata.product_log_id and Url to target.url. Check that permitted clicks retain a verdict in your feed. Blocked clicks and missing verdicts are blind spots.
- Map [GuardDuty EC2 findings](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-ec2.html) type to security_result.rule_name and instance ID to target.resource.name. Populate additional fields accountId and archived as strings. Confirm traffic direction and process ownership. Tor contact alone cannot establish multi-hop use.
- Cisco requires DHCP snooping or dynamic ARP inspection. Normalize product_event_type to the exact mnemonic in each rule, retain the message in metadata.description and extract principal.hostname and interface into the host and port fields. Drops may reflect stale bindings or misconfigured trust.
- Run python attack/test_p2_reviews.py --review 111 and replay both hits and controls in each console. Check blocked clicks, archived findings, unrelated switch messages and missing command arguments.

| ID | Evidence | Signal | Platforms |
|---|---|---|---|
| T1027.001 | Partial | [The filesystem utility requests a size change for an executable in user temporary storage.](../google-secops-yaral/windows-endpoint/temp_image_size_change.yaral) | SIEM + EDR |
| T1036.002 | Partial | [PowerShell references a right-to-left override in an executable rename operation.](../google-secops-yaral/windows-endpoint/rtl_rename_marker.yaral) | SIEM + EDR |
| T1036.003 | Partial | [PowerShell references copying the certificate utility to a public service host filename.](../google-secops-yaral/windows-endpoint/renamed_certutil_copy.yaral) | SIEM + EDR |
| T1036.008 | Partial | [The Rundll32 arguments reference a Downloads path and a JPEG filename followed by a comma.](../google-secops-yaral/windows-endpoint/rundll32_downloads_jpeg_export_argument.yaral) | SIEM + EDR |
| T1090.003 | Partial | [GuardDuty reports EC2 communication with Tor infrastructure.](../google-secops-yaral/cloud-infrastructure/ec2_tor_client.yaral) | SIEM Only |
| T1204.001 | Partial | [Safe Links records a permitted email click on a malware-classified URL.](../google-secops-yaral/email-security/email_malware_click.yaral) | SIEM Only |
| T1498.001 | Partial | [GuardDuty identifies an EC2 instance as a possible source of an outbound TCP flood.](../google-secops-yaral/cloud-infrastructure/ec2_tcp_flood.yaral) | SIEM Only |
| T1557.002 | Partial | [Dynamic ARP inspection rejects a reply that conflicts with the switch binding database.](../google-secops-yaral/network-firewall/switch_invalid_arp_reply.yaral) | SIEM Only |
| T1557.003 | Partial | [DHCP snooping drops a server offer on an untrusted switch port.](../google-secops-yaral/network-firewall/switch_rogue_offer.yaral) | SIEM Only |
| T1559.002 | Partial | [Office launches PowerShell referencing Excel DDE channel initiation and command execution.](../google-secops-yaral/windows-endpoint/office_dde_call.yaral) | SIEM + EDR |
| T1566.003 | Partial | [Safe Links records a permitted Teams click on a phishing-classified URL.](../google-secops-yaral/identity-saas/teams_phish_click.yaral) | SIEM Only |

### Review of 126 P2 gaps

The [register](p2-126.csv) covers all IDs deferred by the [144-ID review](p2-144.csv). Three selections observe a specific command or request and twelve are partial leads. The 111 deferred at that stage required stronger attribution or site-specific telemetry.

- **Windows**. Collect full process arguments and verify target image and parent. Five rules require an immediate Office parent. Test the same commands under a different parent. Inspect effective task names, file origin, transfer direction, script data flow and actual outcomes. Jam filenames, API names and script fragments can match unrelated activity. Limit exceptions to approved workflows.
- **VMware**. The PowerCLI search observes the Windows management client. Confirm [guest execution](https://developer.broadcom.com/powercli/latest/vmware.vimautomation.core/commands/invoke-vmscript) with guest and vCenter records. The separate ESXi selection needs shell.log mapped to product_event_type, VMware to vendor_name, the host to principal.hostname and command text to metadata.description. It covers only the long option form. Verify actual VM state and authorized emergency shutdowns.
- **Cisco IOS**. Enable configuration change logging. Map the device hostname, Cisco vendor, CFGLOG_LOGGEDCMD event type and original logged command text. The selection covers removal of a remote logging host. Verify change tickets and remaining destinations. The two device Sigma rules require normalized EventType and Message fields.
- **AWS**. Require CloudTrail management events with the full commercial root ARN in principal.user.userid, eventName in product_event_type and eventSource in target.application. Verify caller type, document identity, target list, error codes and node invocation results. SendCommand alone cannot prove successful deployment or movement.
- **Validation**. Run python attack/test_p2_reviews.py --review 126 and replay sanitized records with alternate parents, missing argument fragments, routine device commands and an assumed role. Do not include guest credentials in alert results. Treat all rules as experimental until verified in the target console.

| ID | Evidence | Signal | Platforms |
|---|---|---|---|
| [T1027.010](https://attack.mitre.org/techniques/T1027/010/) | Partial | [Office launches PowerShell referencing character assembly and expression evaluation.](../google-secops-yaral/windows-endpoint/office_expression_fragments.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_expression_fragments.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_expression_fragments.cql) · [S1](../sentinelone-dv/windows-endpoint/office_expression_fragments.s1ql) |
| [T1027.013](https://attack.mitre.org/techniques/T1027/013/) | Partial | [Office launches PowerShell referencing text decoding and a binary write in temporary storage.](../google-secops-yaral/windows-endpoint/office_encoded_file.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_encoded_file.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_encoded_file.cql) · [S1](../sentinelone-dv/windows-endpoint/office_encoded_file.s1ql) |
| [T1036.004](https://attack.mitre.org/techniques/T1036/004/) | Partial | [Scheduled task creation references WindowsUpdate and a public profile path.](../google-secops-yaral/windows-endpoint/update_task_public.yaral) | [Sigma](../sigma-rules/windows-endpoint/update_task_public.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/update_task_public.cql) · [S1](../sentinelone-dv/windows-endpoint/update_task_public.s1ql) |
| [T1036.005](https://attack.mitre.org/techniques/T1036/005/) | Partial | [A copy command references a system service host name under the public profile.](../google-secops-yaral/windows-endpoint/public_service_host_name.yaral) | [Sigma](../sigma-rules/windows-endpoint/public_service_host_name.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/public_service_host_name.cql) · [S1](../sentinelone-dv/windows-endpoint/public_service_host_name.s1ql) |
| [T1059.008](https://attack.mitre.org/techniques/T1059/008/) | Direct | [Cisco configuration audit records a command removing a remote logging destination.](../google-secops-yaral/network-firewall/ios_logging_removal.yaral) | [Sigma](../sigma-rules/network-firewall/ios_logging_removal.yml) · SIEM only |
| [T1059.012](https://attack.mitre.org/techniques/T1059/012/) | Direct | [An ESXi shell audit references forced termination of a virtual machine process.](../google-secops-yaral/virtualization/esxi_forced_vm_stop.yaral) | [Sigma](../sigma-rules/virtualization/esxi_forced_vm_stop.yml) · SIEM only |
| [T1072](https://attack.mitre.org/techniques/T1072/) | Partial | [The AWS root identity requests command dispatch through Systems Manager.](../google-secops-yaral/cloud-infrastructure/root_ssm_dispatch.yaral) | [Sigma](../sigma-rules/cloud-infrastructure/root_ssm_dispatch.yml) · SIEM only |
| [T1074.002](https://attack.mitre.org/techniques/T1074/002/) | Partial | [Recursive spreadsheet copy arguments reference documents and a remote public profile.](../google-secops-yaral/windows-endpoint/admin_share_stage.yaral) | [Sigma](../sigma-rules/windows-endpoint/admin_share_stage.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/admin_share_stage.cql) · [S1](../sentinelone-dv/windows-endpoint/admin_share_stage.s1ql) |
| [T1127.003](https://attack.mitre.org/techniques/T1127/003/) | Partial | [Jam receives a downloaded build definition through a file argument.](../google-secops-yaral/windows-endpoint/jamplus_downloaded_build.yaral) | [Sigma](../sigma-rules/windows-endpoint/jamplus_downloaded_build.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/jamplus_downloaded_build.cql) · [S1](../sentinelone-dv/windows-endpoint/jamplus_downloaded_build.s1ql) |
| [T1218.015](https://attack.mitre.org/techniques/T1218/015/) | Partial | [Electron arguments reference JavaScript in temporary application storage.](../google-secops-yaral/windows-endpoint/electron_temp_javascript.yaral) | [Sigma](../sigma-rules/windows-endpoint/electron_temp_javascript.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/electron_temp_javascript.cql) · [S1](../sentinelone-dv/windows-endpoint/electron_temp_javascript.s1ql) |
| [T1221](https://attack.mitre.org/techniques/T1221/) | Partial | [Office starts PowerShell referencing a remote Word document template.](../google-secops-yaral/windows-endpoint/office_remote_template.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_remote_template.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_remote_template.cql) · [S1](../sentinelone-dv/windows-endpoint/office_remote_template.s1ql) |
| [T1480.002](https://attack.mitre.org/techniques/T1480/002/) | Partial | [Office launches PowerShell referencing an existing mutex and an exit path.](../google-secops-yaral/windows-endpoint/office_mutex_guard.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_mutex_guard.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_mutex_guard.cql) · [S1](../sentinelone-dv/windows-endpoint/office_mutex_guard.s1ql) |
| [T1497.003](https://attack.mitre.org/techniques/T1497/003/) | Partial | [Office launches PowerShell referencing measured sleep duration.](../google-secops-yaral/windows-endpoint/office_clock_comparison.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_clock_comparison.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_clock_comparison.cql) · [S1](../sentinelone-dv/windows-endpoint/office_clock_comparison.s1ql) |
| [T1561.002](https://attack.mitre.org/techniques/T1561/002/) | Direct | [PowerShell arguments request unattended removal of disk partition information.](../google-secops-yaral/windows-endpoint/disk_clear_request.yaral) | [Sigma](../sigma-rules/windows-endpoint/disk_clear_request.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/disk_clear_request.cql) · [S1](../sentinelone-dv/windows-endpoint/disk_clear_request.s1ql) |
| [T1675](https://attack.mitre.org/techniques/T1675/) | Partial | [PowerCLI guest execution arguments reference an encoded command.](../google-secops-yaral/windows-endpoint/powercli_guest_encoded.yaral) | [Sigma](../sigma-rules/windows-endpoint/powercli_guest_encoded.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/powercli_guest_encoded.cql) · [S1](../sentinelone-dv/windows-endpoint/powercli_guest_encoded.s1ql) |

### Review of 144 P2 gaps

The [register](p2-144.csv) covers every ID deferred by the [164-ID review](p2-164.csv). Fourteen Windows and four Linux selections provide five direct and thirteen partial mappings. The 126 deferred at that stage required additional evidence or environment-specific baselines.

- **Office context**. Ten rules require Word, Excel, PowerPoint or Outlook as the immediate creator. Verify Sysmon or EDR parent image mapping and full arguments. Compare with authorized reporting, mailbox inventory and diagnostics. Test the same child under Explorer. Intervening shells and scripts on disk can escape these rules.
- **Windows activity**. Confirm the actual direction and volume of copy operations with share access, destination writes and file hashes. A service request can fail. API references, input checks, timing checks and script decompression in source text require independent runtime confirmation. Check script blocks and actual effects before escalating.
- **Linux activity**. Verify executable identity, resulting artifact type and file location for packing, embedding and symbol removal. Confirm the actual virtual disk and guest launch for QEMU. Exclude approved build, training and virtualization hosts only after checking the job owner.
- **Replay**. Run python attack/test_p2_reviews.py --review 144 and replay sanitized records with the correct image and markers, then remove one marker or change the parent. Verify whitespace, quoting and short option handling per platform. Keep sensitive arguments out of case summaries.

| ID | Evidence | Signal | Platforms |
|---|---|---|---|
| [T1005](https://attack.mitre.org/techniques/T1005/) | Partial | [A file copy references local profile documents and PDF selection.](../google-secops-yaral/windows-endpoint/local_document_export.yaral) | [Sigma](../sigma-rules/windows-endpoint/local_document_export.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/local_document_export.cql) · [S1](../sentinelone-dv/windows-endpoint/local_document_export.s1ql) |
| [T1027.002](https://attack.mitre.org/techniques/T1027/002/) | Direct | [UPX requests high compression on a temporary path.](../google-secops-yaral/linux-macos/temp_upx_pack.yaral) | [Sigma](../sigma-rules/linux-macos/temp_upx_pack.yml) · [Falcon](../crowdstrike-cql/linux-macos/temp_upx_pack.cql) · [S1](../sentinelone-dv/linux-macos/temp_upx_pack.s1ql) |
| [T1027.003](https://attack.mitre.org/techniques/T1027/003/) | Direct | [Steghide requests embedding a file in a carrier with temporary storage involved.](../google-secops-yaral/linux-macos/temp_stego_embed.yaral) | [Sigma](../sigma-rules/linux-macos/temp_stego_embed.yml) · [Falcon](../crowdstrike-cql/linux-macos/temp_stego_embed.cql) · [S1](../sentinelone-dv/linux-macos/temp_stego_embed.s1ql) |
| [T1027.007](https://attack.mitre.org/techniques/T1027/007/) | Partial | [PowerShell references native procedure lookup and delegate conversion.](../google-secops-yaral/windows-endpoint/managed_api_lookup.yaral) | [Sigma](../sigma-rules/windows-endpoint/managed_api_lookup.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/managed_api_lookup.cql) · [S1](../sentinelone-dv/windows-endpoint/managed_api_lookup.s1ql) |
| [T1027.008](https://attack.mitre.org/techniques/T1027/008/) | Direct | [Symbol removal targets an artifact under shared memory.](../google-secops-yaral/linux-macos/shared_memory_strip.yaral) | [Sigma](../sigma-rules/linux-macos/shared_memory_strip.yml) · [Falcon](../crowdstrike-cql/linux-macos/shared_memory_strip.cql) · [S1](../sentinelone-dv/linux-macos/shared_memory_strip.s1ql) |
| [T1027.011](https://attack.mitre.org/techniques/T1027/011/) | Partial | [PowerShell references a user registry read, decoding and expression evaluation.](../google-secops-yaral/windows-endpoint/registry_script_load.yaral) | [Sigma](../sigma-rules/windows-endpoint/registry_script_load.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/registry_script_load.cql) · [S1](../sentinelone-dv/windows-endpoint/registry_script_load.s1ql) |
| [T1027.015](https://attack.mitre.org/techniques/T1027/015/) | Partial | [Office starts PowerShell referencing decoded compressed data and decompression.](../google-secops-yaral/windows-endpoint/office_script_inflate.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_script_inflate.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_script_inflate.cql) · [S1](../sentinelone-dv/windows-endpoint/office_script_inflate.s1ql) |
| [T1039](https://attack.mitre.org/techniques/T1039/) | Partial | [Office references recursive text file discovery and reads on an administrative share.](../google-secops-yaral/windows-endpoint/office_network_documents.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_network_documents.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_network_documents.cql) · [S1](../sentinelone-dv/windows-endpoint/office_network_documents.s1ql) |
| [T1087.003](https://attack.mitre.org/techniques/T1087/003/) | Direct | [Office invokes an unrestricted mailbox enumeration query.](../google-secops-yaral/windows-endpoint/office_mail_inventory.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_mail_inventory.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_mail_inventory.cql) · [S1](../sentinelone-dv/windows-endpoint/office_mail_inventory.s1ql) |
| [T1119](https://attack.mitre.org/techniques/T1119/) | Partial | [Office references recursive spreadsheet collection and copying with public storage.](../google-secops-yaral/windows-endpoint/office_document_collection.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_document_collection.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_document_collection.cql) · [S1](../sentinelone-dv/windows-endpoint/office_document_collection.s1ql) |
| [T1217](https://attack.mitre.org/techniques/T1217/) | Partial | [Office launches PowerShell referencing Chrome profile directory enumeration.](../google-secops-yaral/windows-endpoint/office_browser_profiles.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_browser_profiles.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_browser_profiles.cql) · [S1](../sentinelone-dv/windows-endpoint/office_browser_profiles.s1ql) |
| [T1497.001](https://attack.mitre.org/techniques/T1497/001/) | Partial | [Office starts PowerShell with hardware identity and virtualization checks.](../google-secops-yaral/windows-endpoint/office_environment_checks.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_environment_checks.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_environment_checks.cql) · [S1](../sentinelone-dv/windows-endpoint/office_environment_checks.s1ql) |
| [T1497.002](https://attack.mitre.org/techniques/T1497/002/) | Partial | [Office launches PowerShell with last input and tick count references.](../google-secops-yaral/windows-endpoint/office_idle_check.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_idle_check.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_idle_check.cql) · [S1](../sentinelone-dv/windows-endpoint/office_idle_check.s1ql) |
| [T1564.006](https://attack.mitre.org/techniques/T1564/006/) | Partial | [A headless virtual machine command references a drive and shared memory.](../google-secops-yaral/linux-macos/shared_memory_guest.yaral) | [Sigma](../sigma-rules/linux-macos/shared_memory_guest.yml) · [Falcon](../crowdstrike-cql/linux-macos/shared_memory_guest.cql) · [S1](../sentinelone-dv/linux-macos/shared_memory_guest.s1ql) |
| [T1569.002](https://attack.mitre.org/techniques/T1569/002/) | Direct | [Office directly starts the service control utility with a start request.](../google-secops-yaral/windows-endpoint/office_service_start.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_service_start.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_service_start.cql) · [S1](../sentinelone-dv/windows-endpoint/office_service_start.s1ql) |
| [T1570](https://attack.mitre.org/techniques/T1570/) | Partial | [Robocopy references recursive executable copying and a Windows administrative share.](../google-secops-yaral/windows-endpoint/admin_share_binary_copy.yaral) | [Sigma](../sigma-rules/windows-endpoint/admin_share_binary_copy.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/admin_share_binary_copy.cql) · [S1](../sentinelone-dv/windows-endpoint/admin_share_binary_copy.s1ql) |
| [T1622](https://attack.mitre.org/techniques/T1622/) | Partial | [Office starts PowerShell referencing two debugger checks.](../google-secops-yaral/windows-endpoint/office_debug_checks.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_debug_checks.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_debug_checks.cql) · [S1](../sentinelone-dv/windows-endpoint/office_debug_checks.s1ql) |
| [T1678](https://attack.mitre.org/techniques/T1678/) | Partial | [Office starts PowerShell referencing both delay and remote retrieval.](../google-secops-yaral/windows-endpoint/office_delay_retrieval.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_delay_retrieval.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_delay_retrieval.cql) · [S1](../sentinelone-dv/windows-endpoint/office_delay_retrieval.s1ql) |

### Review of 164 P2 gaps

The [decision register](p2-164.csv) accounts for all IDs deferred by the [186-ID review](p2-186.csv). This pass adds 18 Windows and two Linux families. Eight observe a specific operation or request. Twelve provide partial evidence. The 144 deferred decisions identify what is needed before alerting.

- **Office parent filters**. Twelve families require Word, Excel, PowerPoint or Outlook to launch the observed process directly. Check parent image attribution and process command lines in each sensor. Test the same child under Explorer as a negative control. Intervening shells, renamed images and missing arguments can cause misses. Review signed automation and document origin.
- **Windows execution and changes**. Check the actual handler, manifest location, completed ACL or registry change, stream name, and resulting processes as applicable. Verify that deleted tasks had previously provided persistence. A proxy setting alone does not prove a control channel. Check scripts for data flow before attributing library archiving or credential capture. Keep credentials out of alerts.
- **Linux**. Require process creation with full arguments for Lua and shred. Check the script or file actually referenced. Confirm shared-memory development workloads and retention jobs before excluding them. The specific image names and option spacing limit coverage.
- **Validation**. Run python attack/test_p2_reviews.py --review 164 and test sanitized process events in the target consoles. Verify the image, each required fragment and parent relationship independently. Match syntax and whitespace handling differ across backends. Review authorized activity over a maintenance cycle before alerting.

| ID | Evidence | Signal | Platforms |
|---|---|---|---|
| [T1036.007](https://attack.mitre.org/techniques/T1036/007/) | Partial | [Windows Script Host references a downloaded JavaScript file with a PDF double extension.](../google-secops-yaral/windows-endpoint/pdf_js_attachment.yaral) | [Sigma](../sigma-rules/windows-endpoint/pdf_js_attachment.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/pdf_js_attachment.cql) · [S1](../sentinelone-dv/windows-endpoint/pdf_js_attachment.s1ql) |
| [T1056.002](https://attack.mitre.org/techniques/T1056/002/) | Partial | [Office starts PowerShell with a customized credential prompt.](../google-secops-yaral/windows-endpoint/office_password_prompt.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_password_prompt.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_password_prompt.cql) · [S1](../sentinelone-dv/windows-endpoint/office_password_prompt.s1ql) |
| [T1059.010](https://attack.mitre.org/techniques/T1059/010/) | Direct | [AutoIt launches with an AU3 script path under Downloads.](../google-secops-yaral/windows-endpoint/autoit_downloads_au3_launch.yaral) | [Sigma](../sigma-rules/windows-endpoint/autoit_downloads_au3_launch.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/autoit_downloads_au3_launch.cql) · [S1](../sentinelone-dv/windows-endpoint/autoit_downloads_au3_launch.s1ql) |
| [T1059.011](https://attack.mitre.org/techniques/T1059/011/) | Direct | [Lua references a script in shared memory.](../google-secops-yaral/linux-macos/lua_shared_script.yaral) | [Sigma](../sigma-rules/linux-macos/lua_shared_script.yml) · [Falcon](../crowdstrike-cql/linux-macos/lua_shared_script.cql) · [S1](../sentinelone-dv/linux-macos/lua_shared_script.s1ql) |
| [T1070.004](https://attack.mitre.org/techniques/T1070/004/) | Direct | [Shred requests removal of files under the system log directory.](../google-secops-yaral/linux-macos/linux_log_file_shred.yaral) | [Sigma](../sigma-rules/linux-macos/linux_log_file_shred.yml) · [Falcon](../crowdstrike-cql/linux-macos/linux_log_file_shred.cql) · [S1](../sentinelone-dv/linux-macos/linux_log_file_shred.s1ql) |
| [T1070.009](https://attack.mitre.org/techniques/T1070/009/) | Partial | [Office requests forced removal of a named scheduled task.](../google-secops-yaral/windows-endpoint/office_task_cleanup.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_task_cleanup.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_task_cleanup.cql) · [S1](../sentinelone-dv/windows-endpoint/office_task_cleanup.s1ql) |
| [T1083](https://attack.mitre.org/techniques/T1083/) | Partial | [Office references a recursive bare directory listing under the public profile.](../google-secops-yaral/windows-endpoint/office_recursive_listing.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_recursive_listing.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_recursive_listing.cql) · [S1](../sentinelone-dv/windows-endpoint/office_recursive_listing.s1ql) |
| [T1090.001](https://attack.mitre.org/techniques/T1090/001/) | Partial | [A Windows port forwarding rule targets remote desktop traffic.](../google-secops-yaral/windows-endpoint/portproxy_rdp.yaral) | [Sigma](../sigma-rules/windows-endpoint/portproxy_rdp.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/portproxy_rdp.cql) · [S1](../sentinelone-dv/windows-endpoint/portproxy_rdp.s1ql) |
| [T1112](https://attack.mitre.org/techniques/T1112/) | Direct | [Office requests a startup registry write with explicit value data.](../google-secops-yaral/windows-endpoint/office_registry_write.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_registry_write.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_registry_write.cql) · [S1](../sentinelone-dv/windows-endpoint/office_registry_write.s1ql) |
| [T1120](https://attack.mitre.org/techniques/T1120/) | Direct | [Office requests USB controller device associations.](../google-secops-yaral/windows-endpoint/office_usb_controller_inventory.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_usb_controller_inventory.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_usb_controller_inventory.cql) · [S1](../sentinelone-dv/windows-endpoint/office_usb_controller_inventory.s1ql) |
| [T1124](https://attack.mitre.org/techniques/T1124/) | Partial | [Office starts a domain time operation.](../google-secops-yaral/windows-endpoint/office_domain_time.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_domain_time.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_domain_time.cql) · [S1](../sentinelone-dv/windows-endpoint/office_domain_time.s1ql) |
| [T1127.002](https://attack.mitre.org/techniques/T1127/002/) | Partial | [A ClickOnce handler references a remote application manifest.](../google-secops-yaral/windows-endpoint/remote_clickonce_handler.yaral) | [Sigma](../sigma-rules/windows-endpoint/remote_clickonce_handler.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/remote_clickonce_handler.cql) · [S1](../sentinelone-dv/windows-endpoint/remote_clickonce_handler.s1ql) |
| [T1218.012](https://attack.mitre.org/techniques/T1218/012/) | Partial | [Office starts shell extension verification with a class identifier.](../google-secops-yaral/windows-endpoint/office_clsid_verification.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_clsid_verification.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_clsid_verification.cql) · [S1](../sentinelone-dv/windows-endpoint/office_clsid_verification.s1ql) |
| [T1559.001](https://attack.mitre.org/techniques/T1559/001/) | Partial | [Office starts PowerShell referencing COM shell execution.](../google-secops-yaral/windows-endpoint/office_shell_com.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_shell_com.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_shell_com.cql) · [S1](../sentinelone-dv/windows-endpoint/office_shell_com.s1ql) |
| [T1560.002](https://attack.mitre.org/techniques/T1560/002/) | Partial | [PowerShell references managed library archive creation and public storage.](../google-secops-yaral/windows-endpoint/managed_zip_staging.yaral) | [Sigma](../sigma-rules/windows-endpoint/managed_zip_staging.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/managed_zip_staging.cql) · [S1](../sentinelone-dv/windows-endpoint/managed_zip_staging.s1ql) |
| [T1564.004](https://attack.mitre.org/techniques/T1564/004/) | Partial | [PowerShell references a named file stream in shared storage.](../google-secops-yaral/windows-endpoint/public_named_stream.yaral) | [Sigma](../sigma-rules/windows-endpoint/public_named_stream.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/public_named_stream.cql) · [S1](../sentinelone-dv/windows-endpoint/public_named_stream.s1ql) |
| [T1614.001](https://attack.mitre.org/techniques/T1614/001/) | Direct | [Office opens PowerShell with a system locale query.](../google-secops-yaral/windows-endpoint/office_system_locale.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_system_locale.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_system_locale.cql) · [S1](../sentinelone-dv/windows-endpoint/office_system_locale.s1ql) |
| [T1653](https://attack.mitre.org/techniques/T1653/) | Direct | [Office requests disabling the AC standby timeout.](../google-secops-yaral/windows-endpoint/office_disables_sleep.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_disables_sleep.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_disables_sleep.cql) · [S1](../sentinelone-dv/windows-endpoint/office_disables_sleep.s1ql) |
| [T1673](https://attack.mitre.org/techniques/T1673/) | Partial | [Office references Hyper-V machine state enumeration.](../google-secops-yaral/windows-endpoint/office_hyperv_inventory.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_hyperv_inventory.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_hyperv_inventory.cql) · [S1](../sentinelone-dv/windows-endpoint/office_hyperv_inventory.s1ql) |
| [T1680](https://attack.mitre.org/techniques/T1680/) | Direct | [Office requests local disk capacity and free space.](../google-secops-yaral/windows-endpoint/office_disk_inventory.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_disk_inventory.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_disk_inventory.cql) · [S1](../sentinelone-dv/windows-endpoint/office_disk_inventory.s1ql) |

### Review of 186 P2 gaps

The [review register](p2-186.csv) revisits each ID deferred by the [210-ID review](p2-210.csv). Twelve new families directly observe an action or request. Ten provide partial leads. The 164 deferred at that stage needed more evidence or a reliable local baseline.

- **Windows discovery**. Sixteen rules require an immediate Word, Excel, PowerPoint or Outlook parent. Map principal process to parent and target process to child, Falcon ParentBaseFileName to the creator and Sigma ParentImage to its full path. Validate the sensor's process ancestry. Office automation and inventory workbooks can match. Intervening shells, renamed tools, alternate command forms and localized group names can be missed. Net commands can also change accounts or groups. Inspect the full arguments.
- **Collection and staging**. Validate device activity for Linux audio and video tools. Confirm file direction, successful writes and subsequent use for staging or concealment. Check approved maintenance, camera testing and migration jobs. Avoid collecting media content.
- **Exchange**. Collect mailbox audit records for [HardDelete](https://learn.microsoft.com/en-us/purview/audit-log-activities). Normalize Exchange to product_name, operation to product_event_type and [LogonType 1](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema) to Admin in additional.fields. Map successful results to ALLOW, UserId to principal and MailboxOwnerUPN to target. Sigma uses the raw numeric logon type. Verify retention actions and administrative remediation before escalation.
- **AWS**. Map CloudTrail eventSource to target.application, eventName to product_event_type and the commercial caller ARN to principal.user.userid. Check root identity, response errors, image provenance and whether a consumer pulled the image. A PutImage request alone cannot establish malicious content.

Run python attack/test_p2_reviews.py --review 186. Replay sanitized events with an unrelated parent, a missing argument, a mailbox owner and an assumed role in the relevant consoles. Literal spacing and path normalization can affect parity.

| ID | Evidence | Signal | Platforms |
|---|---|---|---|
| [T1007](https://attack.mitre.org/techniques/T1007/) | Direct | [Office starts a query for all service states.](../google-secops-yaral/windows-endpoint/office_service_inventory.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_service_inventory.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_service_inventory.cql) · [S1](../sentinelone-dv/windows-endpoint/office_service_inventory.s1ql) |
| [T1010](https://attack.mitre.org/techniques/T1010/) | Partial | [Office launches a verbose task listing with window information.](../google-secops-yaral/windows-endpoint/office_window_inventory.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_window_inventory.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_window_inventory.cql) · [S1](../sentinelone-dv/windows-endpoint/office_window_inventory.s1ql) |
| [T1012](https://attack.mitre.org/techniques/T1012/) | Direct | [Office queries startup registry entries.](../google-secops-yaral/windows-endpoint/office_run_query.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_run_query.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_run_query.cql) · [S1](../sentinelone-dv/windows-endpoint/office_run_query.s1ql) |
| [T1016.002](https://attack.mitre.org/techniques/T1016/002/) | Direct | [Office starts saved wireless profile enumeration.](../google-secops-yaral/windows-endpoint/office_wifi_profiles.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_wifi_profiles.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_wifi_profiles.cql) · [S1](../sentinelone-dv/windows-endpoint/office_wifi_profiles.s1ql) |
| [T1033](https://attack.mitre.org/techniques/T1033/) | Direct | [Office requests detailed current identity and group information.](../google-secops-yaral/windows-endpoint/office_identity_details.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_identity_details.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_identity_details.cql) · [S1](../sentinelone-dv/windows-endpoint/office_identity_details.s1ql) |
| [T1049](https://attack.mitre.org/techniques/T1049/) | Direct | [Office requests network connections with numeric endpoints and process IDs.](../google-secops-yaral/windows-endpoint/office_socket_list.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_socket_list.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_socket_list.cql) · [S1](../sentinelone-dv/windows-endpoint/office_socket_list.s1ql) |
| [T1057](https://attack.mitre.org/techniques/T1057/) | Direct | [Office requests process names and identifiers through WMIC.](../google-secops-yaral/windows-endpoint/office_process_inventory.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_process_inventory.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_process_inventory.cql) · [S1](../sentinelone-dv/windows-endpoint/office_process_inventory.s1ql) |
| [T1069.001](https://attack.mitre.org/techniques/T1069/001/) | Partial | [Office references local administrator membership through Net.](../google-secops-yaral/windows-endpoint/office_local_admins.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_local_admins.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_local_admins.cql) · [S1](../sentinelone-dv/windows-endpoint/office_local_admins.s1ql) |
| [T1069.002](https://attack.mitre.org/techniques/T1069/002/) | Partial | [Office invokes Net against the Domain Admins group.](../google-secops-yaral/windows-endpoint/office_domain_admins.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_domain_admins.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_domain_admins.cql) · [S1](../sentinelone-dv/windows-endpoint/office_domain_admins.s1ql) |
| [T1070.008](https://attack.mitre.org/techniques/T1070/008/) | Direct | [Exchange records a successful administrator hard deletion in a mailbox.](../google-secops-yaral/email-security/admin_mail_purge.yaral) | [Sigma](../sigma-rules/email-security/admin_mail_purge.yml) · SIEM only |
| [T1074.001](https://attack.mitre.org/techniques/T1074/001/) | Partial | [Recursive copy arguments reference user documents and public storage.](../google-secops-yaral/windows-endpoint/local_archive_stage.yaral) | [Sigma](../sigma-rules/windows-endpoint/local_archive_stage.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/local_archive_stage.cql) · [S1](../sentinelone-dv/windows-endpoint/local_archive_stage.s1ql) |
| [T1082](https://attack.mitre.org/techniques/T1082/) | Direct | [Office requests system information in CSV format.](../google-secops-yaral/windows-endpoint/office_system_inventory.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_system_inventory.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_system_inventory.cql) · [S1](../sentinelone-dv/windows-endpoint/office_system_inventory.s1ql) |
| [T1087.001](https://attack.mitre.org/techniques/T1087/001/) | Direct | [Office uses WMIC to enumerate local user names.](../google-secops-yaral/windows-endpoint/office_local_accounts.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_local_accounts.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_local_accounts.cql) · [S1](../sentinelone-dv/windows-endpoint/office_local_accounts.s1ql) |
| [T1087.002](https://attack.mitre.org/techniques/T1087/002/) | Partial | [Office invokes a domain account operation using Net.](../google-secops-yaral/windows-endpoint/office_domain_accounts.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_domain_accounts.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_domain_accounts.cql) · [S1](../sentinelone-dv/windows-endpoint/office_domain_accounts.s1ql) |
| [T1123](https://attack.mitre.org/techniques/T1123/) | Direct | [Audio recording specifies a duration and temporary WAV file.](../google-secops-yaral/linux-macos/linux_temp_audio.yaral) | [Sigma](../sigma-rules/linux-macos/linux_temp_audio.yml) · [Falcon](../crowdstrike-cql/linux-macos/linux_temp_audio.cql) · [S1](../sentinelone-dv/linux-macos/linux_temp_audio.s1ql) |
| [T1125](https://attack.mitre.org/techniques/T1125/) | Partial | [FFmpeg references a video device and temporary storage.](../google-secops-yaral/linux-macos/linux_temp_video.yaral) | [Sigma](../sigma-rules/linux-macos/linux_temp_video.yml) · [Falcon](../crowdstrike-cql/linux-macos/linux_temp_video.cql) · [S1](../sentinelone-dv/linux-macos/linux_temp_video.s1ql) |
| [T1135](https://attack.mitre.org/techniques/T1135/) | Direct | [Office requests share information including hidden shares.](../google-secops-yaral/windows-endpoint/office_share_inventory.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_share_inventory.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_share_inventory.cql) · [S1](../sentinelone-dv/windows-endpoint/office_share_inventory.s1ql) |
| [T1201](https://attack.mitre.org/techniques/T1201/) | Partial | [Office requests a domain password policy operation.](../google-secops-yaral/windows-endpoint/office_domain_policy.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_domain_policy.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_domain_policy.cql) · [S1](../sentinelone-dv/windows-endpoint/office_domain_policy.s1ql) |
| [T1518.002](https://attack.mitre.org/techniques/T1518/002/) | Partial | [Office requests Volume Shadow Copy writer inventory.](../google-secops-yaral/windows-endpoint/backup_writer_inventory.yaral) | [Sigma](../sigma-rules/windows-endpoint/backup_writer_inventory.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/backup_writer_inventory.cql) · [S1](../sentinelone-dv/windows-endpoint/backup_writer_inventory.s1ql) |
| [T1525](https://attack.mitre.org/techniques/T1525/) | Partial | [A commercial AWS root identity requests ECR image publication.](../google-secops-yaral/cloud-infrastructure/root_ecr_image.yaral) | [Sigma](../sigma-rules/cloud-infrastructure/root_ecr_image.yml) · SIEM only |
| [T1564.001](https://attack.mitre.org/techniques/T1564/001/) | Partial | [Copy arguments reference shared memory and a hidden temporary path.](../google-secops-yaral/linux-macos/linux_hidden_copy.yaral) | [Sigma](../sigma-rules/linux-macos/linux_hidden_copy.yml) · [Falcon](../crowdstrike-cql/linux-macos/linux_hidden_copy.cql) · [S1](../sentinelone-dv/linux-macos/linux_hidden_copy.s1ql) |
| [T1654](https://attack.mitre.org/techniques/T1654/) | Direct | [Office starts event log enumeration.](../google-secops-yaral/windows-endpoint/office_event_log_list.yaral) | [Sigma](../sigma-rules/windows-endpoint/office_event_log_list.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/office_event_log_list.cql) · [S1](../sentinelone-dv/windows-endpoint/office_event_log_list.s1ql) |

### Review of 210 P2 gaps

The [follow-up register](p2-210.csv) records the 210 IDs deferred by the [first P2 review](p2-230.csv). This pass selects 24 more families and retains the collection requirements for the 186 deferred at that point. Direct evidence describes the requested action. A process launch or API request cannot establish its outcome.

- **Windows**. Require full original process arguments. Verify remote targets, effective ACLs and output files. Baseline installers, help desk diagnostics and signed management scripts. Method names in PowerShell text require confirmation with script logging and process or network events. Protect clipboard and input data.
- **Linux, macOS and containers**. Verify target ownership, effective mount namespace and resulting file changes. The two CLI rules require process creation on the client running docker or kubectl. Control-plane logs alone will not match. Check the destination context, audit result and authorization separately.
- **CloudTrail**. Enable Lambda Invoke data events and EC2 management events. Normalize eventSource, eventName and the exact commercial root ARN as described in the previous review. Verify userIdentity.type and exclude approved emergency use. For volume changes check the snapshot or image and task completion. Replacement alone cannot establish rollback.
- **Testing**. Run python attack/test_p2_reviews.py --review 210. Test each vendor console with sanitized positive and negative records. Literal fragments miss alternate paths, whitespace and switches. An approved administrator can match the same arguments. Suppress only verified workflows.

| ID | Evidence | Signal | Platforms |
|---|---|---|---|
| [T1027.004](https://attack.mitre.org/techniques/T1027/004/) | Partial | [C sharp compilation references temporary storage and executable output.](../google-secops-yaral/windows-endpoint/temporary_csharp_compile.yaral) | [Sigma](../sigma-rules/windows-endpoint/temporary_csharp_compile.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/temporary_csharp_compile.cql) · [S1](../sentinelone-dv/windows-endpoint/temporary_csharp_compile.s1ql) |
| [T1047](https://attack.mitre.org/techniques/T1047/) | Direct | [Remote WMI process creation references PowerShell.](../google-secops-yaral/windows-endpoint/remote_wmi_shell.yaral) | [Sigma](../sigma-rules/windows-endpoint/remote_wmi_shell.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/remote_wmi_shell.cql) · [S1](../sentinelone-dv/windows-endpoint/remote_wmi_shell.s1ql) |
| [T1056.001](https://attack.mitre.org/techniques/T1056/001/) | Partial | [PowerShell references keyboard polling, foreground window inspection and file appends.](../google-secops-yaral/windows-endpoint/keyboard_polling_markers.yaral) | [Sigma](../sigma-rules/windows-endpoint/keyboard_polling_markers.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/keyboard_polling_markers.cql) · [S1](../sentinelone-dv/windows-endpoint/keyboard_polling_markers.s1ql) |
| [T1059.005](https://attack.mitre.org/techniques/T1059/005/) | Direct | [Console script host runs a public profile VBScript without its banner.](../google-secops-yaral/windows-endpoint/public_vbs_nologo.yaral) | [Sigma](../sigma-rules/windows-endpoint/public_vbs_nologo.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/public_vbs_nologo.cql) · [S1](../sentinelone-dv/windows-endpoint/public_vbs_nologo.s1ql) |
| [T1059.007](https://attack.mitre.org/techniques/T1059/007/) | Direct | [Windows Script Host requests batch mode for downloaded JavaScript.](../google-secops-yaral/windows-endpoint/downloaded_js_batch.yaral) | [Sigma](../sigma-rules/windows-endpoint/downloaded_js_batch.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/downloaded_js_batch.cql) · [S1](../sentinelone-dv/windows-endpoint/downloaded_js_batch.s1ql) |
| [T1059.013](https://attack.mitre.org/techniques/T1059/013/) | Direct | [Kubectl requests an interactive shell in the system namespace.](../google-secops-yaral/containers-kubernetes/container_interactive_exec.yaral) | [Sigma](../sigma-rules/containers-kubernetes/container_interactive_exec.yml) · [Falcon](../crowdstrike-cql/containers-kubernetes/container_interactive_exec.cql) · [S1](../sentinelone-dv/containers-kubernetes/container_interactive_exec.s1ql) |
| [T1070.007](https://attack.mitre.org/techniques/T1070/007/) | Partial | [Forced registry deletion targets Windows network profiles.](../google-secops-yaral/windows-endpoint/remove_network_profiles.yaral) | [Sigma](../sigma-rules/windows-endpoint/remove_network_profiles.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/remove_network_profiles.cql) · [S1](../sentinelone-dv/windows-endpoint/remove_network_profiles.s1ql) |
| [T1115](https://attack.mitre.org/techniques/T1115/) | Partial | [PowerShell references clipboard access and a web request body.](../google-secops-yaral/windows-endpoint/clipboard_web_markers.yaral) | [Sigma](../sigma-rules/windows-endpoint/clipboard_web_markers.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/clipboard_web_markers.cql) · [S1](../sentinelone-dv/windows-endpoint/clipboard_web_markers.s1ql) |
| [T1202](https://attack.mitre.org/techniques/T1202/) | Partial | [Forfiles references encoded PowerShell in a command action.](../google-secops-yaral/windows-endpoint/forfiles_script_shell.yaral) | [Sigma](../sigma-rules/windows-endpoint/forfiles_script_shell.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/forfiles_script_shell.cql) · [S1](../sentinelone-dv/windows-endpoint/forfiles_script_shell.s1ql) |
| [T1216.001](https://attack.mitre.org/techniques/T1216/001/) | Direct | [Printer publishing script references an HTTP script moniker.](../google-secops-yaral/windows-endpoint/pubprn_remote_script.yaral) | [Sigma](../sigma-rules/windows-endpoint/pubprn_remote_script.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/pubprn_remote_script.cql) · [S1](../sentinelone-dv/windows-endpoint/pubprn_remote_script.s1ql) |
| [T1218.014](https://attack.mitre.org/techniques/T1218/014/) | Partial | [Management console receives a downloaded snap-in document.](../google-secops-yaral/windows-endpoint/downloaded_console.yaral) | [Sigma](../sigma-rules/windows-endpoint/downloaded_console.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/downloaded_console.cql) · [S1](../sentinelone-dv/windows-endpoint/downloaded_console.s1ql) |
| [T1222.001](https://attack.mitre.org/techniques/T1222/001/) | Partial | [Recursive ACL change under Program Files references Everyone and full access.](../google-secops-yaral/windows-endpoint/everyone_full_programs.yaral) | [Sigma](../sigma-rules/windows-endpoint/everyone_full_programs.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/everyone_full_programs.cql) · [S1](../sentinelone-dv/windows-endpoint/everyone_full_programs.s1ql) |
| [T1222.002](https://attack.mitre.org/techniques/T1222/002/) | Direct | [Chmod requests a set-user-ID bit on a temporary file.](../google-secops-yaral/linux-macos/temp_setuid.yaral) | [Sigma](../sigma-rules/linux-macos/temp_setuid.yml) · [Falcon](../crowdstrike-cql/linux-macos/temp_setuid.cql) · [S1](../sentinelone-dv/linux-macos/temp_setuid.s1ql) |
| [T1518.001](https://attack.mitre.org/techniques/T1518/001/) | Direct | [WMIC requests security product display names from Security Center.](../google-secops-yaral/windows-endpoint/securitycenter_inventory.yaral) | [Sigma](../sigma-rules/windows-endpoint/securitycenter_inventory.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/securitycenter_inventory.cql) · [S1](../sentinelone-dv/windows-endpoint/securitycenter_inventory.s1ql) |
| [T1564.003](https://attack.mitre.org/techniques/T1564/003/) | Partial | [Hidden PowerShell references HTTP content retrieval.](../google-secops-yaral/windows-endpoint/hidden_download_shell.yaral) | [Sigma](../sigma-rules/windows-endpoint/hidden_download_shell.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/hidden_download_shell.cql) · [S1](../sentinelone-dv/windows-endpoint/hidden_download_shell.s1ql) |
| [T1564.011](https://attack.mitre.org/techniques/T1564/011/) | Partial | [Nohup references an executable in shared memory.](../google-secops-yaral/linux-macos/nohup_shared_exec.yaral) | [Sigma](../sigma-rules/linux-macos/nohup_shared_exec.yml) · [Falcon](../crowdstrike-cql/linux-macos/nohup_shared_exec.cql) · [S1](../sentinelone-dv/linux-macos/nohup_shared_exec.s1ql) |
| [T1564.013](https://attack.mitre.org/techniques/T1564/013/) | Partial | [Bind mount references the null device and a procfs path.](../google-secops-yaral/linux-macos/bind_proc_mask.yaral) | [Sigma](../sigma-rules/linux-macos/bind_proc_mask.yml) · [Falcon](../crowdstrike-cql/linux-macos/bind_proc_mask.cql) · [S1](../sentinelone-dv/linux-macos/bind_proc_mask.s1ql) |
| [T1569.001](https://attack.mitre.org/techniques/T1569/001/) | Direct | [Launchctl requests a system bootstrap using a temporary property list.](../google-secops-yaral/linux-macos/launchctl_tmp_bootstrap.yaral) | [Sigma](../sigma-rules/linux-macos/launchctl_tmp_bootstrap.yml) · [Falcon](../crowdstrike-cql/linux-macos/launchctl_tmp_bootstrap.cql) · [S1](../sentinelone-dv/linux-macos/launchctl_tmp_bootstrap.s1ql) |
| [T1578.004](https://attack.mitre.org/techniques/T1578/004/) | Partial | [AWS root identity requests ec2 CreateReplaceRootVolumeTask.](../google-secops-yaral/cloud-infrastructure/root_createreplacerootvolumetask.yaral) | [Sigma](../sigma-rules/cloud-infrastructure/root_createreplacerootvolumetask.yml) · SIEM only |
| [T1612](https://attack.mitre.org/techniques/T1612/) | Direct | [Docker build arguments reference a tagged image and shared memory.](../google-secops-yaral/containers-kubernetes/docker_build_temp.yaral) | [Sigma](../sigma-rules/containers-kubernetes/docker_build_temp.yml) · [Falcon](../crowdstrike-cql/containers-kubernetes/docker_build_temp.cql) · [S1](../sentinelone-dv/containers-kubernetes/docker_build_temp.s1ql) |
| [T1615](https://attack.mitre.org/techniques/T1615/) | Direct | [Group Policy results are exported to public HTML storage.](../google-secops-yaral/windows-endpoint/public_gpo_report.yaral) | [Sigma](../sigma-rules/windows-endpoint/public_gpo_report.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/public_gpo_report.cql) · [S1](../sentinelone-dv/windows-endpoint/public_gpo_report.s1ql) |
| [T1647](https://attack.mitre.org/techniques/T1647/) | Direct | [PlistBuddy changes program arguments in a launch agent definition.](../google-secops-yaral/linux-macos/plist_login_rewrite.yaral) | [Sigma](../sigma-rules/linux-macos/plist_login_rewrite.yml) · [Falcon](../crowdstrike-cql/linux-macos/plist_login_rewrite.cql) · [S1](../sentinelone-dv/linux-macos/plist_login_rewrite.s1ql) |
| [T1648](https://attack.mitre.org/techniques/T1648/) | Direct | [AWS root identity requests lambda Invoke.](../google-secops-yaral/cloud-infrastructure/root_invoke.yaral) | [Sigma](../sigma-rules/cloud-infrastructure/root_invoke.yml) · SIEM only |
| [T1652](https://attack.mitre.org/techniques/T1652/) | Partial | [Driverquery requests a remote verbose machine-readable driver list.](../google-secops-yaral/windows-endpoint/remote_driver_report.yaral) | [Sigma](../sigma-rules/windows-endpoint/remote_driver_report.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/remote_driver_report.cql) · [S1](../sentinelone-dv/windows-endpoint/remote_driver_report.s1ql) |

### Review of 230 P2 gaps

The [decision register](p2-230.csv) covers the 230 P2 IDs without evidence at e19fe1d. We selected 20 families with a distinctive combination of executable and arguments or an IAM inventory request by the AWS root identity. The 210 rows deferred at that point identify the missing evidence or baseline needed to distinguish routine activity. The [original priorities](gap-review.csv) remain historical.

- **Windows** requires the original process image and full arguments. Review installer signatures, temporary path ownership, parent context and resulting child processes. Trust discovery and connection cleanup can be normal administration. Baseline by host role and exclude verified maintenance scripts. For mailbox activity confirm successful copy direction.
- **Linux and macOS** require endpoint process collection. Verify service start, capture permissions, resource fork direction, reference file order and effective Finder settings as appropriate. A command line alone cannot prove an operation succeeded.
- **AWS** requires CloudTrail management events for IAM. Map eventSource to target.application, eventName to metadata.product_event_type and userIdentity.arn to principal.user.userid. Only commercial partition root ARNs match. Verify they come from root sessions. Review emergency access and errorCode separately. Denied requests can match. IAM calls have no corresponding endpoint searches.
- **Translation limits**. Sigma uses Image and CommandLine or raw CloudTrail fields. Map those fields before conversion. EDR searches and Sigma can match different spacing or path formats. In particular, legacy DV and Sigma use literal fragments. Avoid duplicate alerts across platforms. Grouping and suppression are specific to SecOps.
- **Replay**. Run python attack/test_p2_reviews.py --review 230, then test actual records with the required markers, one missing marker, another image and an assumed role. Pilot with authorized administrators. Do not run the command fragments.

The Sigma column in the repository matrix counts available family translations. The family inventory retains original pack paths for pack entries and uses sigma-rules elsewhere. File availability does not establish equivalent behavior or vendor compilation.

| ID | Evidence | Signal | Platforms |
|---|---|---|---|
| [T1040](https://attack.mitre.org/techniques/T1040/) | Direct | [tcpdump requests capture on all interfaces with an output path under /dev/shm.](../google-secops-yaral/linux-macos/tcpdump_any_interface_shm_output_request.yaral) | [Sigma](../sigma-rules/linux-macos/tcpdump_any_interface_shm_output_request.yml) · [Falcon](../crowdstrike-cql/linux-macos/tcpdump_any_interface_shm_output_request.cql) · [S1](../sentinelone-dv/linux-macos/tcpdump_any_interface_shm_output_request.s1ql) |
| [T1059.006](https://attack.mitre.org/techniques/T1059/006/) | Partial | [Inline Python combines network retrieval with dynamic execution markers.](../google-secops-yaral/linux-macos/python_remote_exec_markers.yaral) | [Sigma](../sigma-rules/linux-macos/python_remote_exec_markers.yml) · [Falcon](../crowdstrike-cql/linux-macos/python_remote_exec_markers.cql) · [S1](../sentinelone-dv/linux-macos/python_remote_exec_markers.s1ql) |
| [T1069.003](https://attack.mitre.org/techniques/T1069/003/) | Direct | [AWS root identity requests IAM ListGroups.](../google-secops-yaral/cloud-infrastructure/root_listgroups.yaral) | [Sigma](../sigma-rules/cloud-infrastructure/root_listgroups.yml) · SIEM only |
| [T1070.005](https://attack.mitre.org/techniques/T1070/005/) | Direct | [Net requests unattended removal of all network connections.](../google-secops-yaral/windows-endpoint/remove_all_share_connections.yaral) | [Sigma](../sigma-rules/windows-endpoint/remove_all_share_connections.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/remove_all_share_connections.cql) · [S1](../sentinelone-dv/windows-endpoint/remove_all_share_connections.s1ql) |
| [T1070.006](https://attack.mitre.org/techniques/T1070/006/) | Partial | [Touch references a system binary and temporary storage in reference mode.](../google-secops-yaral/linux-macos/reference_time_system_binary.yaral) | [Sigma](../sigma-rules/linux-macos/reference_time_system_binary.yml) · [Falcon](../crowdstrike-cql/linux-macos/reference_time_system_binary.cql) · [S1](../sentinelone-dv/linux-macos/reference_time_system_binary.s1ql) |
| [T1087.004](https://attack.mitre.org/techniques/T1087/004/) | Direct | [AWS root identity requests IAM ListUsers.](../google-secops-yaral/cloud-infrastructure/root_listusers.yaral) | [Sigma](../sigma-rules/cloud-infrastructure/root_listusers.yml) · SIEM only |
| [T1113](https://attack.mitre.org/techniques/T1113/) | Direct | [Silent screen capture targets temporary PNG storage.](../google-secops-yaral/linux-macos/silent_screen_capture.yaral) | [Sigma](../sigma-rules/linux-macos/silent_screen_capture.yml) · [Falcon](../crowdstrike-cql/linux-macos/silent_screen_capture.cql) · [S1](../sentinelone-dv/linux-macos/silent_screen_capture.s1ql) |
| [T1114.001](https://attack.mitre.org/techniques/T1114/001/) | Partial | [Robocopy references Outlook archives and public storage.](../google-secops-yaral/windows-endpoint/mailbox_archive_copy.yaral) | [Sigma](../sigma-rules/windows-endpoint/mailbox_archive_copy.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/mailbox_archive_copy.cql) · [S1](../sentinelone-dv/windows-endpoint/mailbox_archive_copy.s1ql) |
| [T1216.002](https://attack.mitre.org/techniques/T1216/002/) | Partial | [App-V publishing arguments reference PowerShell and a download method.](../google-secops-yaral/windows-endpoint/appv_script_expression.yaral) | [Sigma](../sigma-rules/windows-endpoint/appv_script_expression.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/appv_script_expression.cql) · [S1](../sentinelone-dv/windows-endpoint/appv_script_expression.s1ql) |
| [T1218.001](https://attack.mitre.org/techniques/T1218/001/) | Partial | [HTML Help opens an embedded topic in a downloaded archive.](../google-secops-yaral/windows-endpoint/downloaded_help_topic.yaral) | [Sigma](../sigma-rules/windows-endpoint/downloaded_help_topic.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/downloaded_help_topic.cql) · [S1](../sentinelone-dv/windows-endpoint/downloaded_help_topic.s1ql) |
| [T1218.002](https://attack.mitre.org/techniques/T1218/002/) | Direct | [Control Panel opens an applet from a public profile.](../google-secops-yaral/windows-endpoint/control_public_applet.yaral) | [Sigma](../sigma-rules/windows-endpoint/control_public_applet.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/control_public_applet.cql) · [S1](../sentinelone-dv/windows-endpoint/control_public_applet.s1ql) |
| [T1218.003](https://attack.mitre.org/techniques/T1218/003/) | Direct | [CMSTP silently processes a temporary connection profile.](../google-secops-yaral/windows-endpoint/cmstp_temp_profile.yaral) | [Sigma](../sigma-rules/windows-endpoint/cmstp_temp_profile.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/cmstp_temp_profile.cql) · [S1](../sentinelone-dv/windows-endpoint/cmstp_temp_profile.s1ql) |
| [T1218.004](https://attack.mitre.org/techniques/T1218/004/) | Direct | [InstallUtil requests uninstallation of a temporary assembly.](../google-secops-yaral/windows-endpoint/installutil_temp_uninstall.yaral) | [Sigma](../sigma-rules/windows-endpoint/installutil_temp_uninstall.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/installutil_temp_uninstall.cql) · [S1](../sentinelone-dv/windows-endpoint/installutil_temp_uninstall.s1ql) |
| [T1218.009](https://attack.mitre.org/techniques/T1218/009/) | Direct | [RegAsm registers a public directory assembly with a codebase.](../google-secops-yaral/windows-endpoint/regasm_public_assembly.yaral) | [Sigma](../sigma-rules/windows-endpoint/regasm_public_assembly.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/regasm_public_assembly.cql) · [S1](../sentinelone-dv/windows-endpoint/regasm_public_assembly.s1ql) |
| [T1220](https://attack.mitre.org/techniques/T1220/) | Partial | [WMIC references a remote HTTPS stylesheet.](../google-secops-yaral/windows-endpoint/wmic_remote_stylesheet.yaral) | [Sigma](../sigma-rules/windows-endpoint/wmic_remote_stylesheet.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/wmic_remote_stylesheet.cql) · [S1](../sentinelone-dv/windows-endpoint/wmic_remote_stylesheet.s1ql) |
| [T1482](https://attack.mitre.org/techniques/T1482/) | Direct | [NLTest requests a comprehensive domain trust listing.](../google-secops-yaral/windows-endpoint/trust_inventory_output.yaral) | [Sigma](../sigma-rules/windows-endpoint/trust_inventory_output.yml) · [Falcon](../crowdstrike-cql/windows-endpoint/trust_inventory_output.cql) · [S1](../sentinelone-dv/windows-endpoint/trust_inventory_output.s1ql) |
| [T1564.002](https://attack.mitre.org/techniques/T1564/002/) | Direct | [Directory Service marks a local account as hidden.](../google-secops-yaral/linux-macos/hidden_local_account.yaral) | [Sigma](../sigma-rules/linux-macos/hidden_local_account.yml) · [Falcon](../crowdstrike-cql/linux-macos/hidden_local_account.cql) · [S1](../sentinelone-dv/linux-macos/hidden_local_account.s1ql) |
| [T1564.009](https://attack.mitre.org/techniques/T1564/009/) | Partial | [A copy references temporary storage and a macOS resource fork.](../google-secops-yaral/linux-macos/temporary_resource_fork.yaral) | [Sigma](../sigma-rules/linux-macos/temporary_resource_fork.yml) · [Falcon](../crowdstrike-cql/linux-macos/temporary_resource_fork.cql) · [S1](../sentinelone-dv/linux-macos/temporary_resource_fork.s1ql) |
| [T1564.014](https://attack.mitre.org/techniques/T1564/014/) | Partial | [A hex attribute write targets Finder metadata in temporary storage.](../google-secops-yaral/linux-macos/temporary_hex_attribute.yaral) | [Sigma](../sigma-rules/linux-macos/temporary_hex_attribute.yml) · [Falcon](../crowdstrike-cql/linux-macos/temporary_hex_attribute.cql) · [S1](../sentinelone-dv/linux-macos/temporary_hex_attribute.s1ql) |
| [T1569.003](https://attack.mitre.org/techniques/T1569/003/) | Direct | [Systemctl requests immediate enablement of a temporary service unit.](../google-secops-yaral/linux-macos/start_temp_unit.yaral) | [Sigma](../sigma-rules/linux-macos/start_temp_unit.yml) · [Falcon](../crowdstrike-cql/linux-macos/start_temp_unit.cql) · [S1](../sentinelone-dv/linux-macos/start_temp_unit.s1ql) |

### Review of 3 P1 gaps

The [register](p1-3.csv) covers the last three P1 IDs open at c76efe7. The 387 IDs then comprised 230 P2, 72 P3 and 85 parents. All three new leads are conditional. The repository supplies correlation rules only. It does not install collectors or populate reference lists.

Keep these rules disabled until the required data has been verified. Use tenant-scoped STRING lists, unique canonical hostnames and synchronized event times. Reject placeholder values. Use process instance keys rather than recycled PIDs. The joins require independent telemetry unavailable in standalone process searches.

- **Linux VDSO**. Restrict linux_trace_sensors and successful_ptrace_poke_operations to confirmed writes. Resolve the address to the live victim mapping at syscall time before labeling target.resource.name as [vdso]. Use memory_integrity_collectors and vdso_executable_snapshots for an independent capture of that mapping's executable bytes. Map the snapshot digest to target.file.sha256. Use the same target process instance key on both records. Separately scope trusted_vdso_hashes by verified kernel build and ABI with consistent byte ranges and lowercase SHA-256. Suppress unknown builds until baselined. A write and mismatch do not prove execution. Test a trusted digest, another victim and a read-only trace.
- **Browser**. Map verified signed-in activity from browser_session_collectors and authenticated_browser_activity to the exact browser process GUID, opaque non-secret session ID and protected_browser_apps entry. Normalize Sysmon event 8 from sysmon_enriched_products with source image as principal and TargetProcessGuid as target process key. Do not infer a session from host or user alone. Test a different GUID and a normal signed helper outside temporary storage. Session closure and browser process isolation can affect attribution.
- **Security UI**. Restrict defender_active_required_hosts to machines requiring active Defender. Use defender_runtime_probes and defender_inactive_readings for independent disabled-state samples, preferably five minutes apart. Use desktop_state_collectors and defender_ui_protected_readings for an observed healthy Defender display on the same device. A backend health response cannot substitute for UI evidence. Store categorical observations only. Verify against service recovery, passive mode and maintenance. Test one disabled sample or an unrelated host. Two readings do not establish continuous downtime or deliberate spoofing.

Run python attack/test_p1_reviews.py --review 3 for static checks. Replay sanitized records in SecOps. Strict second-level ordering excludes simultaneous events.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1055.014](https://attack.mitre.org/techniques/T1055/014/) | Partial | [A successful ptrace write into a Linux VDSO precedes an unexpected executable mapping digest in the same process.](../google-secops-yaral/endpoint-alerts/vdso_write_integrity.yaral) | SIEM Only |
| [T1185](https://attack.mitre.org/techniques/T1185/) | Partial | [A temporary executable creates a remote thread in a browser with a recently active authenticated session.](../google-secops-yaral/endpoint-alerts/browser_thread_session.yaral) | SIEM Only |
| [T1685.003](https://attack.mitre.org/techniques/T1685/003/) | Partial | [An observed Defender healthy display conflicts with independent disabled protection readings before and after it.](../google-secops-yaral/endpoint-alerts/defender_ui_conflict.yaral) | SIEM Only |

### Review of 5 P1 gaps

The [register](p1-5.csv) covers all five P1 gaps at 7ad8a14. The 390 IDs then comprised 3 P1, 230 P2, 72 P3 and 85 parents. Both new rules require tenant-scoped STRING lists and enriched central records. Leave disabled until the following evidence is available.

- **Google Workspace**. [MITRE](https://attack.mitre.org/techniques/T1697/) includes generating an application password on a compromised account. Map identity_incident_sources and confirmed_account_compromises to independently confirmed incidents timestamped at compromise onset. Compare successive complete [Directory ASP inventories](https://developers.google.com/workspace/admin/directory/reference/rest/v1/asps) by user and codeId. Only emit new_used_asp_events from workspace_asp_collectors for a new codeId with creationTime after the baseline and nonzero lastTimeUsed at or after creation. Use creationTime as event time, codeId as target.resource.name and the same immutable target.user.userid on both feeds. Never collect the secret. Exclude initial snapshots and existing credentials. Late ingestion may require historical replay. Same-second creation and events outside 24 hours are missed.
- **SSH**. Populate ssh_channel_auditors and accepted_ssh_mux_sessions only from verified successful session opens over an existing [ControlMaster](https://man.openbsd.org/ssh_config#ControlMaster). Join the local socket instance and master process start key to the authenticated connection. Map the original caller login identity to principal.user.userid and the master owner to target.user.userid using the same identity namespace. Populate protected_ssh_master_owners with reviewed identities. Use the master connection ID as network.session_id. Reject unknown IDs. Connection attempts and ordinary SSH logs alone are insufficient. Same-user theft is invisible.

Run python attack/test_p1_reviews.py --review 5 and replay sanitized controls including first snapshots, denied channels and same-owner sessions. Neither rule proves unauthorized use. At that stage the remaining gaps required kernel-specific memory verification (T1055.014), authenticated browser manipulation (T1185) and independent UI versus protection state comparison (T1685.003).

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1563.001](https://attack.mitre.org/techniques/T1563/001/) | Partial | [A different login identity opens a new channel through an active SSH master owned by a protected account.](../google-secops-yaral/endpoint-alerts/ssh_cross_user_channel.yaral) | SIEM Only |
| [T1697](https://attack.mitre.org/techniques/T1697/) | Partial | [A newly created Google Workspace application password shows use after a confirmed account compromise.](../google-secops-yaral/identity-saas/compromised_account_asp.yaral) | SIEM Only |

### Review of 7 P1 gaps

The [register](p1-7.csv) covers the seven P1 gaps at 08a37a0. The 392 IDs then included 5 P1, 230 P2, 72 P3 and 85 parents. Keep both central rules disabled until the required enrichment is verified. Use tenant-specific STRING lists and reject placeholder IDs and hashes.

- **Outlook forms**. Restrict outlook_form_auditors and committed_form_publications to successful form publication records. Map mailbox ID to target.user.userid and form ID to target.resource.name. A separate decoder must identify a process launch in an event handler and map its finding to security_result.rule_name using form_handler_process_actions. Map the exact published definition SHA-256 to target.file.sha256 and maintain approved_form_hashes from reviewed releases. Test a script-free form and approved digest as controls. Publication alone cannot establish client execution.
- **Autonomous defenses**. Use defense_input_scanners and indirect_injection_findings for explicit detections on allowed input. Use defense_workflow_auditors, terminal_required_check_omissions and autonomous_defense_apps for an independent final audit of mandatory checks skipped after retries, excluding policy exceptions. Both feeds need the same unique run ID in target.resource.name and lowercase input SHA-256 in target.file.sha256. A blocked artifact, different run or completed check should fail. Same-second and delayed audits beyond 30 minutes are blind spots. Investigate outages before attributing causality.

Run python attack/test_p1_reviews.py --review 7 and replay sanitized controls in SecOps. Remaining blockers include kernel memory provenance for T1055.014, authenticated browser state for T1185, cross-user control socket attribution for T1563.001, independent UI and engine comparison for T1685.003 and verified extraction of an existing application password for T1697.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1137.003](https://attack.mitre.org/techniques/T1137/003/) | Partial | [A committed Outlook custom form contains a decoded event handler with a process launch action outside the approved form inventory.](../google-secops-yaral/email-security/scripted_outlook_form.yaral) | SIEM Only |
| [T1685.007](https://attack.mitre.org/techniques/T1685/007/) | Partial | [An automation audit records a missing mandatory defense after a security agent processed an artifact flagged for indirect prompt injection.](../google-secops-yaral/ai-ml-threats/injection_defense_omission.yaral) | SIEM Only |

### Review of 9 P1 gaps

The [review register](p1-9.csv) covers all P1 gaps at fa444a5. The 394 IDs then comprised 7 P1, 230 P2, 72 P3 and 85 parents. VDSO changes require runtime memory evidence. For Outlook forms, SSH and browser sessions, verify the trigger or session owner. UI changes, autonomous protection loss and app password theft still require independent confirmation.

Both rules depend on central release inventories unavailable to standalone endpoint searches. Use tenant and release scoped STRING lists with verified lowercase SHA-256 hashes. Reject placeholder hashes and disable these rules if lists are stale or empty.

- **macOS**. Restrict mac_image_sensors and confirmed_dylib_loads to verified image loads. File opens alone are insufficient. Map the loader to principal.process.file and the module to target.file. Populate tracked_libcrypto_consumers with builds that resolve libcrypto by search path and approved_libcrypto_hashes with their approved dependencies. Check the actual dyld lookup sequence and exclude authorized development builds.
- **Windows**. Populate tracked_system_net_callers with parent builds verified to request net.exe by bare name and approved_system_net_hashes with the expected system binaries. Preserve the original command line and actual child path and hash. Join parent hashes by process instance. Verify search order independently because the command line can differ from the image requested.

Run python attack/test_p1_reviews.py --review 9. Replay sanitized events with approved and unknown hashes, expected and temporary paths, and a fully qualified Windows invocation. Other dependency names and paths remain blind spots.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1574.004](https://attack.mitre.org/techniques/T1574/004/) | Partial | [A tracked macOS application loads an unapproved libcrypto dylib from shared or temporary storage.](../google-secops-yaral/endpoint-alerts/unexpected_dylib_resolution.yaral) | SIEM Only |
| [T1574.008](https://attack.mitre.org/techniques/T1574/008/) | Partial | [A tracked Windows parent starts a bare net.exe command resolved to an unapproved public or temporary executable.](../google-secops-yaral/endpoint-alerts/unexpected_net_resolution.yaral) | SIEM Only |

### Review of 11 P1 gaps

The [register](p1-11.csv) covers all 11 P1 gaps at 882e035. The 396 IDs then comprised 9 P1, 230 P2, 72 P3 and 85 parents. The two new rules provide partial evidence of weak file permissions. Confirm the writer's actual access path and the prior owner before escalation.

- Scope each deployment to one tenant and software inventory. Populate protected_binary_fim_products and confirmed_low_privilege_writes with trusted file integrity feeds and event codes that independently establish successful writes by non-elevated tokens. A username alone is insufficient. Reject placeholder hashes, ambiguous hosts and unverified privilege data.
- Maintain tracked_service_executables from existing service configurations and tracked_installer_executables from manifest-listed installer helpers. Populate approved_service_digests and approved_installer_digests from signed release inventories. Use STRING lists, identical canonical paths and lowercase post-write and execution SHA-256 values. Scope lists by deployment group. A globally approved digest could conceal substitution.
- Map the writer SID to principal.user.userid on the change and the child SID to target.user.userid on launch. Verify the process feed records parent paths and child hashes. Both rules need centralized inventory and privilege enrichment beyond standalone endpoint searches. Leave disabled where enrichment is unavailable.
- Replay sanitized records with the same host, path and hash followed by a SYSTEM launch within 30 minutes. Test mismatched hashes, approved upgrades, reversed order and non-SYSTEM launches as negatives. Same-second events, delayed starts, other service accounts and indirect parent chains are blind spots. Verify the parent signature and check maintenance history.

Run python attack/test_p1_reviews.py --review 11 for offline checks.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1574.005](https://attack.mitre.org/techniques/T1574/005/) | Partial | [A low-privilege change to a tracked installer executable precedes a matching SYSTEM launch by msiexec.exe.](../google-secops-yaral/endpoint-alerts/privileged_installer_replacement.yaral) | SIEM Only |
| [T1574.010](https://attack.mitre.org/techniques/T1574/010/) | Partial | [A low-privilege change to a tracked service executable precedes a matching SYSTEM launch by services.exe.](../google-secops-yaral/endpoint-alerts/privileged_service_replacement.yaral) | SIEM Only |

### Review of 13 P1 gaps

The [register](p1-13.csv) reviews all P1 gaps at 7c4b973. The 398 IDs then comprised 11 P1, 230 P2, 72 P3 and 85 parents. Both leads depend on central enrichment beyond standalone endpoint searches. Keep them disabled until the following data contracts and tenant-scoped STRING lists have been validated.

- **Entra**. Join [risk detections](https://learn.microsoft.com/en-us/graph/api/resources/riskdetection?view=graph-rest-1.0) to successful sign-ins by tenant, request ID and immutable user ID. Handle delayed detections and discard ambiguous joins. Emit USER_LOGIN with ALLOW, the riskEventType in product_event_type, request ID in product_log_id and user ID in target.user.userid. Populate entra_enriched_products with the trusted feed and entra_successful_otp_steps with exact rule_name labels derived only from successful interactive SMS or OATH second-factor steps. Exclude satisfied-by-claim and push-only records. Investigate session issuance independently. This does not prove capture of the code.
- **DLL**. Enable targeted [Sysmon event 7](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) collection. Join event 1 by host and ProcessGuid to supply principal.process.file.sha256. Map ImageLoaded and its digest to target.file. Populate sysmon_enriched_products with verified products, system_version_dll_loaders with executable hashes independently known to require the system library and approved_version_dll_hashes with approved module digests across supported builds. Normalize hashes to lowercase, reject placeholders and monitor inventory freshness. A mismatched library requires investigation of legitimate packaging and actual resolution order.

Run python attack/test_p1_reviews.py --review 13. Replay sanitized records and verify that approved hashes, unrelated paths, other risk events and mismatched request IDs do not alert.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1111](https://attack.mitre.org/techniques/T1111/) | Partial | [Entra flags an attacker in the middle on a successful sign-in with a fresh one-time code challenge.](../google-secops-yaral/identity-saas/entra_aitm_otp.yaral) | SIEM Only |
| [T1574.001](https://attack.mitre.org/techniques/T1574/001/) | Partial | [An inventoried loader uses an unapproved version.dll from a public or temporary directory.](../google-secops-yaral/endpoint-alerts/unexpected_version_library.yaral) | SIEM Only |

### Review of 15 P1 gaps

The [register](p1-15.csv) reviews all 15 P1 gaps at c24483a. The 400 IDs then included 13 P1, 230 P2, 72 P3 and 85 parents. Both new rules prioritize existing vendor findings. Neither independently detects forgery or memory modification.

- Map only trusted Defender for Identity alerts. Populate the tenant-specific STRING lists mdi_alert_products and mdi_alert_types from verified product and event values. Use the exact English title in security_result.rule_name and stable source alert ID in metadata.product_log_id. Deduplicate downstream by that ID.
- Resolve the affected DC or destination service host to target.hostname. Maintain normalized FQDNs in mdi_domain_controllers and mdi_sensitive_services respectively. Reject records with only a reporting sensor or client address. Missing enrichment or renamed titles will suppress matches.
- Check [classic alert availability](https://learn.microsoft.com/en-us/defender-for-identity/alerts-mdi-classic) before enabling the skeleton key selection. Verify authentication integrity independently. For the [XDR AP-REQ finding](https://learn.microsoft.com/en-us/defender-for-identity/alerts-xdr), investigate ticket acceptance and issuance across all relevant realms. Incomplete KDC logs cannot establish forgery.

Run python attack/test_p1_reviews.py --review 15. Replay sanitized alerts with matching and unrelated assets. Generic downgrade events and AS-REQ findings should fail. No Falcon or SentinelOne process translation can reproduce these centralized findings.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1556.001](https://attack.mitre.org/techniques/T1556/001/) | Partial | [Defender for Identity reports a suspected skeleton key downgrade on an inventoried domain controller.](../google-secops-yaral/identity-saas/mdi_dc_skeleton_key.yaral) | SIEM Only |
| [T1558.002](https://attack.mitre.org/techniques/T1558/002/) | Partial | [Defender for Identity flags a suspicious application ticket presentation to a sensitive service host.](../google-secops-yaral/identity-saas/mdi_sensitive_ap_req.yaral) | SIEM Only |

### Review of 17 P1 gaps

The [decision register](p1-17.csv) covers the 17 P1 gaps at 0ffe4ae. The 402 IDs then comprised 15 P1, 230 P2, 72 P3 and 85 parents.

- **Windows** requires inline PowerShell arguments. Check memory telemetry for an altered thread local storage callback and execution during initialization. Source inspection can match. Ordinary PE parsing without a remote write should fail. Encoded commands and scripts on disk are blind spots.
- **Kubernetes** requires process creation visibility inside Linux containers, including full curl arguments and node identity. API audit events alone are insufficient. Verify the actual file, workload identity, network destination and response. The selection tests separate substrings and cannot prove delivery. Normal bearer header use should fail. Legacy DV requires literal spacing. Other mount paths and clients are blind spots.

Run python attack/test_p1_reviews.py --review 17 and replay sanitized records in each console. Never include live tokens.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1055.005](https://attack.mitre.org/techniques/T1055/005/) | Partial | [PowerShell references a TLS callback directory alongside remote memory writes and thread resumption.](../google-secops-yaral/windows-endpoint/tls_callback_write.yaral) | SIEM + EDR |
| [T1528](https://attack.mitre.org/techniques/T1528/) | Partial | [Curl arguments reference a mounted Kubernetes service account token as binary request data.](../google-secops-yaral/containers-kubernetes/mounted_token_upload.yaral) | SIEM + EDR |

### Review of 20 P1 gaps

The [register](p1-20.csv) reviews the 20 P1 IDs open at 8efa1e5. The 404 IDs then included 17 P1, 230 P2, 72 P3 and 85 parents.

All three leads require full Windows PowerShell process arguments. API names in source text may match without execution. Encoded input, scripts on disk, numeric constants and compiled tools can escape these selections. Check approved interop tests and source scans. Confirm a mapped PE at the remote thread start, a changed extra window slot in the shell, or a foreign callback executed by the list owner respectively. Routine window styling or sorting alone should fail. Run python attack/test_p1_reviews.py --review 20 and replay controls in each console.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1055.002](https://attack.mitre.org/techniques/T1055/002/) | Partial | [PowerShell references PE header handling alongside remote memory and thread operations.](../google-secops-yaral/windows-endpoint/pe_image_markers.yaral) | SIEM + EDR |
| [T1055.011](https://attack.mitre.org/techniques/T1055/011/) | Partial | [PowerShell references taskbar window pointer access together with a remote memory write.](../google-secops-yaral/windows-endpoint/window_extra_markers.yaral) | SIEM + EDR |
| [T1055.015](https://attack.mitre.org/techniques/T1055/015/) | Partial | [PowerShell references list view sorting messages alongside remote memory writing.](../google-secops-yaral/windows-endpoint/list_callback_markers.yaral) | SIEM + EDR |

### Review of 24 P1 gaps

The [decision register](p1-24.csv) tracks the 24 outstanding P1 IDs at 1c31d88. The 407 IDs then comprised 20 P1, 230 P2, 72 P3 and 85 parents. Prioritize service file write attribution, actual loader resolution and protected session access telemetry for follow-up.

All four selections require process creation with full target image and command line. They match terms in one record without enforcing execution order. Test against packaging systems, interop tests and source scanners before alerting. Limit exclusions to verified workflows and hosts. Legacy DV matches literal spaces. Quoted arguments, different switches, truncated commands, scripts on disk and encoded input may evade these narrow selections.

| Lead | Confirm before escalation | Negative control |
|---|---|---|
| Windows service ImagePath | Verify an existing service key, the writer's effective rights, a successful value change and subsequent service launch. Admin changes alone cannot establish weak permissions. | Query without a write or change to a system directory |
| macOS dependency rewrite | Check the [old and new arguments](https://www.manpagez.com/man/1/install_name_tool/), compare installed load commands and signature with a trusted release and inspect the loaded file. This does not establish search order hijacking. | Rewrite away from temporary storage |
| Process doppelgänging | Link the rolled-back transaction to the image section and resulting process. Inline API names alone can occur in test source. | Transaction handling without native process creation |
| KernelCallbackTable | Confirm a modified callback in the target process and execution at the new address. | Ordinary GUI messaging without remote writes |

Run python attack/test_p1_reviews.py --review 24 and replay sanitized positive and negative process events in each console.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1055.013](https://attack.mitre.org/techniques/T1055/013/) | Partial | [PowerShell references transacted file access, section creation, rollback and native process creation together.](../google-secops-yaral/windows-endpoint/transaction_section_markers.yaral) | SIEM + EDR |
| [T1554](https://attack.mitre.org/techniques/T1554/) | Partial | [An installed macOS application is referenced in a dependency rewrite from an rpath library to temporary storage.](../google-secops-yaral/linux-macos/app_dependency_rewrite.yaral) | SIEM + EDR |
| [T1574.011](https://attack.mitre.org/techniques/T1574/011/) | Partial | [Registry utility arguments reference a service ImagePath update and a public profile executable.](../google-secops-yaral/windows-endpoint/service_public_image.yaral) | SIEM + EDR |
| [T1574.013](https://attack.mitre.org/techniques/T1574/013/) | Partial | [PowerShell references a kernel callback table, remote memory writing and window messaging together.](../google-secops-yaral/windows-endpoint/gui_callback_markers.yaral) | SIEM + EDR |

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

Run python attack/test_p1_reviews.py --review 29 for offline selector tests. Replay sanitized process records in each console. Legacy DV uses literal whitespace. The rules do not prove that any call succeeded or that a module loaded.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1055.003](https://attack.mitre.org/techniques/T1055/003/) | Partial | [PowerShell references a thread context change with suspension, remote memory writing and resumption.](../google-secops-yaral/windows-endpoint/thread_context_change.yaral) | SIEM + EDR |
| [T1106](https://attack.mitre.org/techniques/T1106/) | Partial | [PowerShell references native memory allocation and writes alongside a native thread creation call.](../google-secops-yaral/windows-endpoint/native_thread_memory.yaral) | SIEM + EDR |
| [T1134.001](https://attack.mitre.org/techniques/T1134/001/) | Partial | [PowerShell references opening and duplicating a process token alongside impersonation.](../google-secops-yaral/windows-endpoint/existing_token_impersonation.yaral) | SIEM + EDR |
| [T1134.003](https://attack.mitre.org/techniques/T1134/003/) | Partial | [PowerShell combines explicit new credentials logon semantics with impersonation.](../google-secops-yaral/windows-endpoint/new_token_impersonation.yaral) | SIEM + EDR |
| [T1547.008](https://attack.mitre.org/techniques/T1547/008/) | Partial | [Registry utility arguments reference an LSA security package change and a DLL in the public profile.](../google-secops-yaral/windows-endpoint/lsa_profile_package.yaral) | SIEM + EDR |

### Review of 33 P1 gaps

The [review register](p1-33.csv) records all outstanding P1 decisions at 23fb321. The 416 gaps then comprised 29 P1, 230 P2, 72 P3 and 85 parents. Prioritize independent process and thread tracing for injection variants and verified file or registry writes linked to privileged consumers for service weaknesses. Preserve separate evidence requirements for browser interception, application token theft and ticket forgery.

All four detections require full process creation arguments. They identify co-occurring strings in one event. Comments, test code and unrelated arguments can match. Script files, encoded arguments, alternate interpreters and truncation can hide these signals. Verify command-line collection and access controls before use.

- **Windows APC** requires all three API names. Check script block logs and trace the write to the address executed by the target thread. A declaration alone cannot establish dispatch. Exclude documented interop tests.
- **Windows token creation** requires both API names and a shell reference. Check the actual child, creator and token logon sessions. Suppress verified management tools by signer and host role.
- **Linux modules** requires inline Python and a shared object reference under /dev/shm. Check loaded file mappings and exclude known build workers. SecOps and Falcon allow versioned Python 3 names. Legacy DV uses a broader substring. Test a normal system library as a control.
- **macOS** covers the short [LLDB](https://lldb.llvm.org/man/lldb.html) name selector with a core capture request. Verify that securityd was the actual target and that attachment succeeded. Exclude approved diagnostics. PID-based targeting and interactive commands are blind spots.

Run python attack/test_p1_reviews.py --review 33 offline. Replay the examples with one required term removed in each console. Legacy DV uses literal whitespace.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1055.004](https://attack.mitre.org/techniques/T1055/004/) | Partial | [PowerShell arguments reference APC queuing together with remote allocation and memory writes.](../google-secops-yaral/windows-endpoint/apc_memory_markers.yaral) | SIEM + EDR |
| [T1129](https://attack.mitre.org/techniques/T1129/) | Partial | [Inline Python references a ctypes library load and a shared object under shared memory.](../google-secops-yaral/linux-macos/python_shm_module.yaral) | SIEM + EDR |
| [T1134.002](https://attack.mitre.org/techniques/T1134/002/) | Partial | [PowerShell references token duplication and token-based process creation alongside a command shell.](../google-secops-yaral/windows-endpoint/token_shell_markers.yaral) | SIEM + EDR |
| [T1555.002](https://attack.mitre.org/techniques/T1555/002/) | Partial | [LLDB targets securityd by name with an explicit core capture request.](../google-secops-yaral/linux-macos/securityd_debug_core.yaral) | SIEM + EDR |

### Review of 37 P1 gaps

The [decision register](p1-37.csv) tracks all P1 IDs open at 1b602a7. Four new leads bring the outstanding total at that point to 420 IDs including 33 P1, 230 P2, 72 P3 and 85 parent IDs. Retain the prior evidence requirements for the other 33. In particular, ordinary module loads cannot establish injection, a login cannot establish token theft and missing KDC logs cannot establish ticket forgery.

#### Deployment and controls

- **Windows command lines** require untruncated process creation data. The [Hashcat](https://hashcat.net/wiki/doku.php?id=example_hashes) selection covers explicit NTLM dictionary options and an NTDS filename marker. Exclude recovery labs and validate input provenance securely. Check a different hash mode as a negative control. The PowerShell selection covers inline managed loaders. Verify data flow and invocation with script block logs. Decoding alone should fail. Renamed tools, alternate syntax, encoded commands and truncated fields can escape these rules. Legacy Deep Visibility uses literal spacing.
- **Linux tracing** requires a trusted central sensor in linux_trace_sensors. Populate successful_ptrace_poke_operations with successful [PTRACE_POKETEXT and PTRACE_POKEDATA](https://man7.org/linux/man-pages/man2/ptrace.2.html) event types only. Resolve the target at syscall time using namespace and process lifetime, then map its full path and stable instance key. Populate protected_linux_service_images with exact service paths. Test denied writes and read-only requests. A write does not establish execution.
- **Windows lineage** requires two independent records within one minute. Populate kernel_creator_sensors and actual_creator_events from kernel creator telemetry, assigned_parent_sensors and assigned_parent_events from process tree data. Map creator and assigned parent respectively to principal.process and the same child to target.process. Normalize all product_specific_process_id values to one shared process start key scheme before comparison. Reject placeholders, recycled PIDs and inconsistent hostnames. Replay an unrelated child and a matching parent as negative controls. Standard parent-only feeds cannot supply this comparison.

Use tenant-scoped STRING reference lists. Keep the two central detections disabled until enrichment and join semantics are verified. Run python attack/test_p1_reviews.py --review 37 and replay positive and negative records in each console.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1055.008](https://attack.mitre.org/techniques/T1055/008/) | Partial | [A temporary Linux executable successfully writes into a protected process with ptrace.](../google-secops-yaral/endpoint-alerts/protected_ptrace_write.yaral) | SIEM Only |
| [T1110.002](https://attack.mitre.org/techniques/T1110/002/) | Partial | [Hashcat requests an NTLM dictionary attack with an NTDS-named input.](../google-secops-yaral/windows-endpoint/ntds_cracking.yaral) | SIEM + EDR |
| [T1134.004](https://attack.mitre.org/techniques/T1134/004/) | Partial | [A script host creates a shell with an independently reported, different trusted parent.](../google-secops-yaral/endpoint-alerts/creator_parent_disagreement.yaral) | SIEM Only |
| [T1620](https://attack.mitre.org/techniques/T1620/) | Partial | [PowerShell combines Base64 decoding with a managed assembly load and entry point invocation.](../google-secops-yaral/windows-endpoint/managed_memory_load.yaral) | SIEM + EDR |

### Review of 43 P1 gaps

The [register](p1-43.csv) records the decision for each gap open at 649c403 and collection needs for deferred IDs. The 424 gaps then comprised 37 P1, 230 P2, 72 P3 and 85 parent IDs. Only the Outlook configuration is directly observed. The other five signals need corroboration.

#### Deployment and controls

Create the STRING reference lists named in each central rule using verified local values. Scope joins and lists to a single tenant. Disable detections where the following evidence is unavailable.

- **Outlook** requires an auditor that decodes an enabled run-program or script action from a successful mailbox rule change. Map mailbox ID to target.user.userid and rule ID to target.resource.name. Exclude disabled actions, ordinary forwarding and failed changes. Confirm client support and execution separately.
- **Cookie identity** requires authoritative successful issuance and accepted signed-cookie logs. Normalize target.application and target.user.userid in one issuer namespace. Map a unique immutable issuance identifier to network.session_id on both sides. Never ingest raw cookies. Exclude delegation, subject switching and reused session IDs. Replay a same-subject event as a negative control. A conflict can indicate a logging defect. Forgery without a matching issuance record is invisible.
- **Transfer DLP** requires product-confirmed delivery, sensitive classification, unmanaged recipient and symmetric-only transfer protocol evidence. Normalize destination hostnames and maintain approved recipients. Exclude blocked attempts and ordinary TLS. Confirm that the channel is separate from C2 before escalation.
- **Windows** requires child and parent process images and original vault arguments. Check parent attribution and drive normalization. Compare the service image with its configured unquoted path. A nested Program.exe should fail the root check. Review approved inventory scripts and confirm credential access separately from enumeration.
- **macOS** requires original defaults arguments. Compare temporary app references with authorized provisioning and inspect the saved host preference and next login. A preference read should fail. Direct plist edits can bypass this signal.

Run python attack/test_p1_reviews.py --review 43 offline and replay representative records in each console before deployment.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1048.001](https://attack.mitre.org/techniques/T1048/001/) | Partial | [A transfer sensor confirms sensitive data delivery to an unmanaged receiver using a shared-secret protocol.](../google-secops-yaral/database-dlp-storage/symmetric_external_delivery.yaral) | SIEM Only |
| [T1137.005](https://attack.mitre.org/techniques/T1137/005/) | Direct | [An enabled Outlook rule has a decoded program-launch or script action.](../google-secops-yaral/email-security/outlook_executable_rule.yaral) | SIEM Only |
| [T1547.007](https://attack.mitre.org/techniques/T1547/007/) | Partial | [A host-specific macOS login window change references a temporary application for reopening.](../google-secops-yaral/linux-macos/macos_loginwindow_temp_app_relaunch_request.yaral) | SIEM + EDR |
| [T1555.004](https://attack.mitre.org/techniques/T1555/004/) | Partial | [Office or a script host launches the Windows vault utility to enumerate credentials.](../google-secops-yaral/windows-endpoint/vault_script_parent.yaral) | SIEM + EDR |
| [T1574.009](https://attack.mitre.org/techniques/T1574/009/) | Partial | [Windows Service Control Manager launches Program.exe at the volume root.](../google-secops-yaral/windows-endpoint/service_root_program.yaral) | SIEM + EDR |
| [T1606.001](https://attack.mitre.org/techniques/T1606/001/) | Partial | [An application accepts a signed cookie for a privileged identity different from the recorded issuance subject.](../google-secops-yaral/identity-saas/cookie_subject_conflict.yaral) | SIEM Only |

### Review of 50 P1 gaps

The [review register](p1-50.csv) covers the 50 P1 IDs outstanding at 5e35493. The Outlook rule directly observes a configuration attempt. Six other families provide partial evidence. The 430 gaps then comprised 43 P1, 230 P2, 72 P3 and 85 parent IDs. Prioritize independent kernel creator data for T1134.004 and service ticket validation for T1558.002.

#### Deployment and controls

Enable each rule only where the fields below have been verified. Scope correlation and STRING lists to one organization. Validate actual [UDM fields](https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list) against representative samples.

- **Process replacement and control traffic** require [Sysmon event 25](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events) enriched with Type in metadata.description and ProcessGuid in target.process.product_specific_process_id. Populate c2_sensor_products and confirmed_c2_rules with trusted network products and established control channel findings. Resolve the flow to its originating process using endpoint socket telemetry and place the same GUID in principal.process.product_specific_process_id. Reject missing or placeholder IDs. Replay a matching outbound flow within ten minutes and repeat with a different GUID or host. Check process image, thread and resume history. Other forms of tampering may also trigger the event.
- **SAML** requires saml_service_providers and successful_signed_saml_logins from the relying party. Scope protected_saml_apps and privileged_saml_users to one issuer trust boundary. In target.resource.name place the lowercase SHA-256 fingerprint of the certificate that verified the accepted assertion. Maintain authorized_saml_signers from independent issuer records including rollover keys. Reject unknown or placeholder values during ingestion. Treat an inventory mismatch as an investigation lead. Check issuance history and trust configuration. Forgery using an authorized signing key can escape this rule.
- **Windows and Linux** require original process arguments. For [Outlook](https://cloud.google.com/blog/topics/threat-intelligence/breaking-the-rules-tough-outlook-for-home-page-attacks), confirm legacy rendering is enabled. For [proc memory](https://attack.mitre.org/techniques/T1055/009/), verify the write succeeded and correlate with target execution. Check reversed input and output as a negative control. Legacy DV uses substrings and can include nonnumeric paths.
- **macOS** requires process events for codesign, installer and osascript. Compare against approved build agents, package deployment and accessibility automation. Inspect actual signature, package hooks and desktop activity. Test a trusted package without an override and a signing operation outside temporary storage.

Run python attack/test_p1_reviews.py --review 50 for offline checks and replay the controls in the relevant consoles.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1055.009](https://attack.mitre.org/techniques/T1055/009/) | Partial | [Disk copying utility targets a numbered process memory file with input from temporary storage.](../google-secops-yaral/linux-macos/proc_memory_write.yaral) | SIEM + EDR |
| [T1055.012](https://attack.mitre.org/techniques/T1055/012/) | Partial | [Sysmon reports image replacement before a network sensor identifies a control channel from the same process.](../google-secops-yaral/endpoint-alerts/replaced_image_control_channel.yaral) | SIEM Only |
| [T1137.004](https://attack.mitre.org/techniques/T1137/004/) | Direct | [Registry utility assigns an HTTP home page to the Outlook Inbox.](../google-secops-yaral/windows-endpoint/outlook_remote_homepage.yaral) | SIEM + EDR |
| [T1546.016](https://attack.mitre.org/techniques/T1546/016/) | Partial | [Installer utility requests installation of an untrusted temporary package on the macOS system volume.](../google-secops-yaral/linux-macos/untrusted_installer_package.yaral) | SIEM + EDR |
| [T1553.002](https://attack.mitre.org/techniques/T1553/002/) | Partial | [Code signing utility requests replacement of an application signature in temporary storage using a Developer ID.](../google-secops-yaral/linux-macos/temporary_app_signing.yaral) | SIEM + EDR |
| [T1606.002](https://attack.mitre.org/techniques/T1606/002/) | Partial | [A protected service accepts a privileged SAML login signed by a key outside the verified issuer inventory.](../google-secops-yaral/identity-saas/unexpected_saml_signer.yaral) | SIEM Only |
| [T1674](https://attack.mitre.org/techniques/T1674/) | Partial | [AppleScript arguments reference System Events keystrokes, Terminal, curl and HTTPS.](../google-secops-yaral/linux-macos/applescript_terminal_keystroke_curl_markers.yaral) | SIEM + EDR |

### Review of 59 P1 gaps

The [decision register](p1-59.csv) covers the 59 P1 IDs outstanding at 5a88df1. One new family directly observes a Mach-O load command insertion attempt. Eight offer partial evidence. That review left 50 P1 IDs among 437 outstanding IDs. The next priorities at that point were process image replacement and resume telemetry for T1055.012, kernel creator attribution for T1134.004 and comprehensive ticket issuance evidence for T1558.002.

#### Deployment and replay requirements

Scope each rule to one organization. Check the [UDM fields](https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list) on sanitized events. The central rules require local enrichment and STRING reference lists. Keep a rule disabled until its prerequisites are verified.

- **Process telemetry** requires full image paths and original arguments. Confirm actual Word template contents, shortcut destination and effective PATH order. The Bash rule needs command text visible at launch and can miss interactive traps. Verify the resulting Mach-O load commands and library signer on macOS. Legacy DV uses literal fragments and can match broader paths and different argument order. Test an ordinary template backup and a PATH append as controls.
- **Remote DCOM** needs remote_com_auditors and completed_remote_mmc_activations for successful remote activations with the resolved server process ID. Exclude approved_com_clients. Join to the direct MMC shell child on canonical destination host and process ID within two minutes. Test mismatched PIDs, different hosts and local activation. Check process start times for PID reuse. Isolated endpoint events lack remote attribution.
- **Remote console hardware** needs nac_inventory_sources and verified_remote_kvm_attachments for identified physical devices. Exclude approved_console_devices. From console_session_sources require established_external_console_sessions indicating actual interactive sessions within 30 minutes of attachment. Resolve a common immutable device ID across both feeds. A generic vendor hostname or address lease is insufficient.
- **Messaging** needs chat_audit_sources and confirmed_message_reads with credential classifications from chat_credential_classifiers. Exclude approved_chat_reviewers. Enrich target.resource.name with a globally unique message ID and network.session_id with an opaque conversation ID. Use only confirmed reads. Avoid storing message text. Test five distinct classified messages in two conversations in five minutes against duplicates and a single conversation.
- **SFTP** needs transfer_dlp_products and completed_sftp_public_key_exchange restricted to completed SFTP delivery with independently verified asymmetric key exchange. Require sensitive_unmanaged_upload_policies and exclude approved_sftp_partners. Test 1 MiB versus one byte less, blocked uploads and incomplete sessions. Verify independence from the control channel before assigning [T1048.002](https://attack.mitre.org/techniques/T1048/002/) during investigation.

Run python attack/test_p1_reviews.py --review 59 for offline checks. Replay the cases in the corresponding vendor consoles before deployment.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1021.003](https://attack.mitre.org/techniques/T1021/003/) | Partial | [Remote COM activation precedes a shell launched by the activated MMC process.](../google-secops-yaral/windows-endpoint/remote_com_shell.yaral) | SIEM Only |
| [T1048.002](https://attack.mitre.org/techniques/T1048/002/) | Partial | [An unmanaged destination receives a sensitive SFTP upload through a verified public-key exchange.](../google-secops-yaral/database-dlp-storage/external_sftp_delivery.yaral) | SIEM Only |
| [T1137.001](https://attack.mitre.org/techniques/T1137/001/) | Partial | [PowerShell references Downloads and requests a forced overwrite of the default Word template.](../google-secops-yaral/windows-endpoint/word_template_replace.yaral) | SIEM + EDR |
| [T1219.003](https://attack.mitre.org/techniques/T1219/003/) | Partial | [An unapproved hardware console identified by NAC establishes an external remote control session.](../google-secops-yaral/network-firewall/unmanaged_remote_console.yaral) | SIEM Only |
| [T1546.005](https://attack.mitre.org/techniques/T1546/005/) | Partial | [Bash command text references an HTTPS download, a temporary path and an exit trap.](../google-secops-yaral/linux-macos/shell_exit_trap.yaral) | SIEM + EDR |
| [T1546.006](https://attack.mitre.org/techniques/T1546/006/) | Direct | [Mach-O editing utility requests adding a temporary dynamic library to an installed application.](../google-secops-yaral/linux-macos/temporary_dylib_insert.yaral) | SIEM + EDR |
| [T1547.009](https://attack.mitre.org/techniques/T1547/009/) | Partial | [PowerShell references saving a startup shortcut with encoded command arguments.](../google-secops-yaral/windows-endpoint/powershell_encoded_startup_shortcut_markers.yaral) | SIEM + EDR |
| [T1552.008](https://attack.mitre.org/techniques/T1552/008/) | Partial | [An account reads five distinct credential-classified chat messages across multiple conversations.](../google-secops-yaral/identity-saas/chat_secret_reads.yaral) | SIEM Only |
| [T1574.007](https://attack.mitre.org/techniques/T1574/007/) | Partial | [Environment utility places a public user subdirectory first in the machine search path.](../google-secops-yaral/windows-endpoint/public_path_prepend.yaral) | SIEM + EDR |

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

Run python attack/test_p1_reviews.py --review 74 for offline checks and replay the controls in vendor consoles.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1029](https://attack.mitre.org/techniques/T1029/) | Partial | [One user delivers sensitive data to the same unmanaged host in the same minute of three consecutive UTC hours.](../google-secops-yaral/database-dlp-storage/hourly_sensitive_transfer.yaral) | SIEM Only |
| [T1037.005](https://attack.mitre.org/techniques/T1037/005/) | Partial | [A temporary directory is recursively copied into legacy macOS StartupItems.](../google-secops-yaral/linux-macos/legacy_startup_copy.yaral) | SIEM + EDR |
| [T1505.006](https://attack.mitre.org/techniques/T1505/006/) | Direct | [A protected ESXi host installs a VIB outside the approved inventory through a verification override.](../google-secops-yaral/virtualization/esxi_unapproved_vib.yaral) | SIEM Only |
| [T1546.001](https://attack.mitre.org/techniques/T1546/001/) | Partial | [A per-user text file open handler redirects to PowerShell.](../google-secops-yaral/windows-endpoint/user_text_handler.yaral) | SIEM + EDR |
| [T1546.014](https://attack.mitre.org/techniques/T1546/014/) | Partial | [A temporary property list is copied to the macOS event monitor rules directory.](../google-secops-yaral/linux-macos/emond_rule_stage.yaral) | SIEM + EDR |
| [T1547.015](https://attack.mitre.org/techniques/T1547/015/) | Direct | [AppleScript requests a hidden login item referencing temporary storage.](../google-secops-yaral/linux-macos/temporary_login_item.yaral) | SIEM + EDR |
| [T1548.002](https://attack.mitre.org/techniques/T1548/002/) | Partial | [A per-user Settings handler points to PowerShell.](../google-secops-yaral/windows-endpoint/user_settings_redirect.yaral) | SIEM + EDR |
| [T1548.004](https://attack.mitre.org/techniques/T1548/004/) | Direct | [AppleScript requests administrator privileges for a shell action referencing a temporary path.](../google-secops-yaral/linux-macos/privileged_applescript_temp.yaral) | SIEM + EDR |
| [T1548.006](https://attack.mitre.org/techniques/T1548/006/) | Partial | [SQLite utility attempts to update an authorization decision in a macOS privacy database.](../google-secops-yaral/linux-macos/privacy_database_update.yaral) | SIEM + EDR |
| [T1550.001](https://attack.mitre.org/techniques/T1550/001/) | Partial | [One delegated access token authorizes protected API requests from distinct devices and IP addresses.](../google-secops-yaral/identity-saas/access_token_device_conflict.yaral) | SIEM Only |
| [T1553.003](https://attack.mitre.org/techniques/T1553/003/) | Direct | [Registry console assigns a signature retrieval provider to a public user path.](../google-secops-yaral/windows-endpoint/sip_provider_redirect.yaral) | SIEM + EDR |
| [T1553.006](https://attack.mitre.org/techniques/T1553/006/) | Direct | [Boot configuration utility requests Windows test signing.](../google-secops-yaral/windows-endpoint/test_signing_enabled.yaral) | SIEM + EDR |
| [T1556.004](https://attack.mitre.org/techniques/T1556/004/) | Direct | [An unexpected operator applies a default device login policy with an unauthenticated fallback.](../google-secops-yaral/network-firewall/device_aaa_fallback.yaral) | SIEM Only |
| [T1574.014](https://attack.mitre.org/techniques/T1574/014/) | Partial | [Environment utility persists a machine-wide .NET domain manager assembly override.](../google-secops-yaral/windows-endpoint/domain_manager_override.yaral) | SIEM + EDR |
| [T1649](https://attack.mitre.org/techniques/T1649/) | Partial | [A CA issues an authentication certificate for a protected identity to a different requester.](../google-secops-yaral/identity-saas/certificate_identity_conflict.yaral) | SIEM Only |

### Review of 95 P1 gaps

The [review register](p1-95.csv) covers every deferred P1 ID at 0501231. Twenty new families add 12 direct observations and eight partial leads. The existing [Mavinject rule](../google-secops-yaral/windows-endpoint/mavinject_library.yaral) already detects a [running-process DLL injection request](https://attack.mitre.org/techniques/T1218/013/). It retains T1218.013 and now also credits [T1055.001](https://attack.mitre.org/techniques/T1055/001/). Verify the resulting module load before claiming successful injection.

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

Run python attack/test_p1_reviews.py --review 95 for offline selection and inventory checks. Replay sanitized samples in each applicable vendor console before enabling the alerts.

| ID | Visibility | Rule | Deployment |
|---|---|---|---|
| [T1011.001](https://attack.mitre.org/techniques/T1011/001/) | Partial | [DLP records a completed sensitive file transfer to an unmanaged Bluetooth receiver.](../google-secops-yaral/database-dlp-storage/bluetooth_sensitive_transfer.yaral) | SIEM Only |
| [T1021.007](https://attack.mitre.org/techniques/T1021/007/) | Partial | [A synchronized account enters a cloud administration portal and grants a privileged role in the same session.](../google-secops-yaral/identity-saas/hybrid_cloud_role_change.yaral) | SIEM Only |
| [T1030](https://attack.mitre.org/techniques/T1030/) | Partial | [One actor delivers at least twelve distinct equal-sized sensitive parts of the same object to an unmanaged site.](../google-secops-yaral/database-dlp-storage/uniform_sensitive_uploads.yaral) | SIEM Only |
| [T1037.003](https://attack.mitre.org/techniques/T1037/003/) | Direct | [Directory audit records a user logon script assigned to an unapproved network share.](../google-secops-yaral/identity-saas/external_logon_script.yaral) | SIEM Only |
| [T1078.001](https://attack.mitre.org/techniques/T1078/001/) | Direct | [A verified factory administrator signs in remotely to a production appliance.](../google-secops-yaral/network-firewall/factory_admin_session.yaral) | SIEM Only |
| [T1137.006](https://attack.mitre.org/techniques/T1137/006/) | Direct | [Registry utility enables startup loading for an Outlook COM add-in.](../google-secops-yaral/windows-endpoint/outlook_addin_load.yaral) | SIEM + EDR |
| [T1176.001](https://attack.mitre.org/techniques/T1176/001/) | Direct | [Chrome policy forces an extension with a cleartext update URL.](../google-secops-yaral/windows-endpoint/extension_insecure_update.yaral) | SIEM + EDR |
| [T1176.002](https://attack.mitre.org/techniques/T1176/002/) | Direct | [VS Code requests a forced extension install from a temporary VSIX package.](../google-secops-yaral/windows-endpoint/temporary_vsix.yaral) | SIEM + EDR |
| [T1199](https://attack.mitre.org/techniques/T1199/) | Partial | [A delegated partner identity grants a privileged role in a protected customer tenant.](../google-secops-yaral/identity-saas/delegated_partner_role.yaral) | SIEM Only |
| [T1505.002](https://attack.mitre.org/techniques/T1505/002/) | Direct | [An unexpected administrator registers a transport agent on a protected Exchange server.](../google-secops-yaral/email-security/exchange_transport_install.yaral) | SIEM Only |
| [T1505.004](https://attack.mitre.org/techniques/T1505/004/) | Direct | [AppCmd requests IIS module installation with a DLL path under Users Public.](../google-secops-yaral/windows-endpoint/appcmd_public_dll_module_install_request.yaral) | SIEM + EDR |
| [T1543.005](https://attack.mitre.org/techniques/T1543/005/) | Direct | [Container CLI requests a privileged auto-restarting container with the host root mounted.](../google-secops-yaral/containers-kubernetes/privileged_restart_container.yaral) | SIEM + EDR |
| [T1546.011](https://attack.mitre.org/techniques/T1546/011/) | Direct | [Quiet shim database installation references a temporary file.](../google-secops-yaral/windows-endpoint/shim_install.yaral) | SIEM + EDR |
| [T1546.013](https://attack.mitre.org/techniques/T1546/013/) | Partial | [PowerShell appends to a profile in a command referencing Base64 decoding.](../google-secops-yaral/windows-endpoint/profile_append.yaral) | SIEM + EDR |
| [T1546.015](https://attack.mitre.org/techniques/T1546/015/) | Partial | [A user COM registration points to a library in a public user folder.](../google-secops-yaral/windows-endpoint/user_com_library.yaral) | SIEM + EDR |
| [T1547.002](https://attack.mitre.org/techniques/T1547/002/) | Direct | [Reg.exe requests a write to the LSA Authentication Packages value.](../google-secops-yaral/windows-endpoint/reg_lsa_authentication_packages_write_request.yaral) | SIEM + EDR |
| [T1547.012](https://attack.mitre.org/techniques/T1547/012/) | Direct | [Registry utility sets the driver for a print processor.](../google-secops-yaral/windows-endpoint/print_processor_library.yaral) | SIEM + EDR |
| [T1553.005](https://attack.mitre.org/techniques/T1553/005/) | Partial | [PowerShell references recursive Downloads enumeration and Unblock-File.](../google-secops-yaral/windows-endpoint/powershell_recursive_downloads_unblock_file.yaral) | SIEM + EDR |
| [T1556.007](https://attack.mitre.org/techniques/T1556/007/) | Direct | [An unexpected administrator changes federation settings on a protected domain.](../google-secops-yaral/identity-saas/domain_federation_change.yaral) | SIEM Only |
| [T1556.008](https://attack.mitre.org/techniques/T1556/008/) | Partial | [A network provider library path is set under a user profile.](../google-secops-yaral/windows-endpoint/network_provider_library.yaral) | SIEM + EDR |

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
| [T1003.005](https://attack.mitre.org/techniques/T1003/005/) | Direct | [Registry console requests a numbered cached domain logon value.](../google-secops-yaral/windows-endpoint/domain_cache_query.yaral) | SIEM + EDR |
| [T1003.007](https://attack.mitre.org/techniques/T1003/007/) | Partial | [Search utility looks for password references in a numbered process environment.](../google-secops-yaral/linux-macos/proc_environment_password.yaral) | SIEM + EDR |
| [T1006](https://attack.mitre.org/techniques/T1006/) | Direct | [Disk copying utility reads a whole disk device into temporary storage.](../google-secops-yaral/linux-macos/raw_disk_to_temp.yaral) | SIEM + EDR |
| [T1021.005](https://attack.mitre.org/techniques/T1021/005/) | Direct | [One account opens VNC sessions to three protected hosts through a remote access gateway in five minutes.](../google-secops-yaral/vpn-remote-access/vnc_jump_fanout.yaral) | SIEM Only |
| [T1037.004](https://attack.mitre.org/techniques/T1037/004/) | Direct | [A temporary file is copied over the system rc.local startup script.](../google-secops-yaral/linux-macos/rc_local_replace.yaral) | SIEM + EDR |
| [T1048.003](https://attack.mitre.org/techniques/T1048/003/) | Partial | [DLP confirms a sensitive file transfer to an unmanaged external host using cleartext FTP.](../google-secops-yaral/database-dlp-storage/sensitive_plaintext_ftp.yaral) | SIEM Only |
| [T1053.002](https://attack.mitre.org/techniques/T1053/002/) | Direct | [A one-time scheduler reads a temporary job file for immediate or relative execution.](../google-secops-yaral/linux-macos/at_temp_job.yaral) | SIEM + EDR |
| [T1078.003](https://attack.mitre.org/techniques/T1078/003/) | Direct | [One client successfully uses local administrator identities on three member computers in five minutes.](../google-secops-yaral/identity-saas/local_admin_remote_fanout.yaral) | SIEM Only |
| [T1110.004](https://attack.mitre.org/techniques/T1110/004/) | Partial | [AWS WAF flags compromised credentials for five distinct login identities from one client on one application.](../google-secops-yaral/waf-load-balancer/compromised_credential_burst.yaral) | SIEM Only |
| [T1207](https://attack.mitre.org/techniques/T1207/) | Partial | [An unexpected principal creates a directory replication settings object on a domain controller.](../google-secops-yaral/identity-saas/directory_replica_creation.yaral) | SIEM Only |
| [T1546.002](https://attack.mitre.org/techniques/T1546/002/) | Direct | [Registry console points the screen saver at a public user directory.](../google-secops-yaral/windows-endpoint/public_screensaver.yaral) | SIEM + EDR |
| [T1546.008](https://attack.mitre.org/techniques/T1546/008/) | Direct | [Reg.exe requests a debugger for the Sticky Keys executable.](../google-secops-yaral/windows-endpoint/reg_sethc_debugger_write_request.yaral) | SIEM + EDR |
| [T1547.010](https://attack.mitre.org/techniques/T1547/010/) | Direct | [Registry console assigns a DLL to a print port monitor.](../google-secops-yaral/windows-endpoint/print_monitor_driver.yaral) | SIEM + EDR |
| [T1547.014](https://attack.mitre.org/techniques/T1547/014/) | Direct | [An Active Setup component receives a PowerShell startup command.](../google-secops-yaral/windows-endpoint/active_setup_shell.yaral) | SIEM + EDR |
| [T1548.005](https://attack.mitre.org/techniques/T1548/005/) | Direct | [Entra records completed activation of a protected directory role by an unexpected beneficiary.](../google-secops-yaral/identity-saas/unapproved_pim_activation.yaral) | SIEM Only |
| [T1552.006](https://attack.mitre.org/techniques/T1552/006/) | Direct | [String search targets the legacy password attribute in SYSVOL policy XML.](../google-secops-yaral/windows-endpoint/gpp_secret_search.yaral) | SIEM + EDR |
| [T1556.003](https://attack.mitre.org/techniques/T1556/003/) | Partial | [Copy utility replaces a protected PAM service configuration from temporary storage.](../google-secops-yaral/linux-macos/pam_stack_replace.yaral) | SIEM + EDR |
| [T1556.005](https://attack.mitre.org/techniques/T1556/005/) | Direct | [A directory change enables reversible password storage for an account.](../google-secops-yaral/identity-saas/reversible_password_enabled.yaral) | SIEM Only |
| [T1574.012](https://attack.mitre.org/techniques/T1574/012/) | Partial | [A persistent CLR profiler path references a library in a public directory.](../google-secops-yaral/windows-endpoint/profiler_public_library.yaral) | SIEM + EDR |
| [T1671](https://attack.mitre.org/techniques/T1671/) | Direct | [An unexpected actor installs an unapproved GitHub App in a protected organization.](../google-secops-yaral/source-control/unapproved_github_app.yaral) | SIEM Only |

### P1 review

The [P1 register](p1-review.csv) covers all 137 priority IDs that were unmapped at ef785c9. Of 22 selected families, 14 directly observe an action or attempt and eight provide investigative leads. The other 115 were deferred to the follow-up above. The previous [review](gap-review.csv) remains a historical snapshot.

Start with the SID history and decoy rules where account inventories are authoritative. Then baseline registry changes and verify cross-account backup ownership. Prioritize image replacement telemetry for T1055.012, service-side ticket validation for T1558.002 and verification of successful reads beyond the T1003.005 query attempt. Process names and failed logons alone would overstate those three.

The [overlap review](overlaps.md) moved four aggregation signals into existing alerts. The [32 metric rules](../google-secops-yaral/metrics-aggregations/README.md) retain independent thresholds or grouping keys.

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
| [T1020.001](https://attack.mitre.org/techniques/T1020/001/) | Partial | [An unapproved principal creates an EC2 traffic mirror session.](../google-secops-yaral/cloud-infrastructure/traffic_mirror_session.yaral) | SIEM Only |
| [T1037.001](https://attack.mitre.org/techniques/T1037/001/) | Direct | [Registry console requests a user logon script assignment.](../google-secops-yaral/windows-endpoint/user_logon_script.yaral) | SIEM + EDR |
| [T1037.002](https://attack.mitre.org/techniques/T1037/002/) | Direct | [The macOS defaults utility requests a LoginHook write for loginwindow.](../google-secops-yaral/linux-macos/macos_defaults_loginhook_write_request.yaral) | SIEM + EDR |
| [T1053.006](https://attack.mitre.org/techniques/T1053/006/) | Direct | [Systemd enables a timer unit from a temporary location.](../google-secops-yaral/linux-macos/timer_from_temp.yaral) | SIEM + EDR |
| [T1078.002](https://attack.mitre.org/techniques/T1078/002/) | Direct | [A domain decoy account successfully authenticates to a Windows host.](../google-secops-yaral/identity-saas/decoy_domain_logon.yaral) | SIEM Only |
| [T1098.005](https://attack.mitre.org/techniques/T1098/005/) | Direct | [A protected identity receives a device registration outside the provisioning actor list.](../google-secops-yaral/identity-saas/protected_device_registration.yaral) | SIEM Only |
| [T1134.005](https://attack.mitre.org/techniques/T1134/005/) | Direct | [A domain controller reports SID history addition by an actor outside the migration list.](../google-secops-yaral/identity-saas/sid_history_added.yaral) | SIEM Only |
| [T1137.002](https://attack.mitre.org/techniques/T1137/002/) | Direct | [Registry console assigns a DLL under the Office test performance key.](../google-secops-yaral/windows-endpoint/office_test_library.yaral) | SIEM + EDR |
| [T1505.005](https://attack.mitre.org/techniques/T1505/005/) | Partial | [Reg.exe requests a Terminal Services ServiceDll change.](../google-secops-yaral/windows-endpoint/reg_terminal_services_dll_write_request.yaral) | SIEM + EDR |
| [T1537](https://attack.mitre.org/techniques/T1537/) | Direct | [AWS Backup reports a completed vault copy from a managed account to an unapproved external account.](../google-secops-yaral/cloud-infrastructure/external_backup_copy.yaral) | SIEM Only |
| [T1546.009](https://attack.mitre.org/techniques/T1546/009/) | Direct | [Reg.exe requests an AppCertDLLs library addition.](../google-secops-yaral/windows-endpoint/reg_appcertdlls_add_request.yaral) | SIEM + EDR |
| [T1546.018](https://attack.mitre.org/techniques/T1546/018/) | Direct | [A temporary file is copied into the Python site customization module.](../google-secops-yaral/linux-macos/python_site_hook.yaral) | SIEM + EDR |
| [T1547.003](https://attack.mitre.org/techniques/T1547/003/) | Direct | [Reg.exe requests a Windows time provider DLL change.](../google-secops-yaral/windows-endpoint/reg_time_provider_dll_write_request.yaral) | SIEM + EDR |
| [T1547.004](https://attack.mitre.org/techniques/T1547/004/) | Direct | [Registry console points Winlogon Userinit at a public user path.](../google-secops-yaral/windows-endpoint/winlogon_userinit.yaral) | SIEM + EDR |
| [T1547.005](https://attack.mitre.org/techniques/T1547/005/) | Direct | [Reg.exe requests a write to the LSA Security Packages value.](../google-secops-yaral/windows-endpoint/reg_lsa_security_packages_write_request.yaral) | SIEM + EDR |
| [T1550.002](https://attack.mitre.org/techniques/T1550/002/) | Partial | [An identity sensor flags pass-the-hash activity matching a successful NTLM network logon.](../google-secops-yaral/identity-saas/hash_reuse_logon.yaral) | SIEM Only |
| [T1550.003](https://attack.mitre.org/techniques/T1550/003/) | Partial | [An identity sensor flags pass-the-ticket activity matching a successful Kerberos network logon.](../google-secops-yaral/identity-saas/ticket_reuse_logon.yaral) | SIEM Only |
| [T1552.004](https://attack.mitre.org/techniques/T1552/004/) | Partial | [The SSH private key path is copied to temporary storage.](../google-secops-yaral/linux-macos/ssh_private_key_stage.yaral) | SIEM + EDR |
| [T1556.002](https://attack.mitre.org/techniques/T1556/002/) | Partial | [Reg.exe requests a write to the LSA Notification Packages value.](../google-secops-yaral/windows-endpoint/reg_lsa_notification_packages_write_request.yaral) | SIEM + EDR |
| [T1558.005](https://attack.mitre.org/techniques/T1558/005/) | Partial | [A Kerberos file cache is copied from temporary storage to shared memory.](../google-secops-yaral/linux-macos/kerberos_cache_copy.yaral) | SIEM + EDR |
| [T1567.003](https://attack.mitre.org/techniques/T1567/003/) | Direct | [DLP records delivery of sensitive content to an external text sharing site.](../google-secops-yaral/database-dlp-storage/sensitive_paste_delivery.yaral) | SIEM Only |
| [T1700](https://attack.mitre.org/techniques/T1700/) | Partial | [An allowed injection verdict precedes a completed sensitive agent upload to an external destination.](../google-secops-yaral/ai-ml-threats/agent_sensitive_delivery.yaral) | SIEM Only |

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
| [T1021.008](https://attack.mitre.org/techniques/T1021/008/) | Direct | [An unapproved principal opens a Systems Manager session to a protected instance.](../google-secops-yaral/cloud-infrastructure/ssm_session.yaral) | SIEM Only |
| [T1053.007](https://attack.mitre.org/techniques/T1053/007/) | Direct | [A non-deployer creates a scheduled workload in a Kubernetes system namespace.](../google-secops-yaral/containers-kubernetes/kubernetes_cronjob.yaral) | SIEM Only |
| [T1136.002](https://attack.mitre.org/techniques/T1136/002/) | Direct | [A single actor creates at least three domain users outside the provisioning workflow.](../google-secops-yaral/identity-saas/domain_account_burst.yaral) | SIEM Only |
| [T1197](https://attack.mitre.org/techniques/T1197/) | Direct | [BITS job notification configured to launch PowerShell.](../google-secops-yaral/windows-endpoint/bits_shell_notify.yaral) | SIEM + EDR |
| [T1218.008](https://attack.mitre.org/techniques/T1218/008/) | Direct | [ODBC configuration utility requests registration of a DLL from a temporary path.](../google-secops-yaral/windows-endpoint/odbc_temp_library.yaral) | SIEM + EDR |
| [T1218.013](https://attack.mitre.org/techniques/T1218/013/) | Direct | [Application virtualization injector targets a running process with a DLL.](../google-secops-yaral/windows-endpoint/mavinject_library.yaral) | SIEM + EDR |
| [T1546.004](https://attack.mitre.org/techniques/T1546/004/) | Partial | [Bash arguments contain curl, HTTPS, append redirection and a .bashrc reference.](../google-secops-yaral/linux-macos/bash_curl_https_bashrc_append_markers.yaral) | SIEM + EDR |
| [T1546.010](https://attack.mitre.org/techniques/T1546/010/) | Direct | [Reg.exe requests an AppInit DLL path change.](../google-secops-yaral/windows-endpoint/reg_appinit_dll_path_write_request.yaral) | SIEM + EDR |
| [T1546.012](https://attack.mitre.org/techniques/T1546/012/) | Direct | [Registry console configures a debugger for an image launch.](../google-secops-yaral/windows-endpoint/ifeo_debugger.yaral) | SIEM + EDR |
| [T1552.002](https://attack.mitre.org/techniques/T1552/002/) | Direct | [Registry console requests the Winlogon default password value.](../google-secops-yaral/windows-endpoint/winlogon_password_query.yaral) | SIEM + EDR |
| [T1552.003](https://attack.mitre.org/techniques/T1552/003/) | Direct | [Search utility looks for password references in Bash history.](../google-secops-yaral/linux-macos/history_password_search.yaral) | SIEM + EDR |
| [T1553.001](https://attack.mitre.org/techniques/T1553/001/) | Direct | [Extended attribute utility removes quarantine from a downloaded application.](../google-secops-yaral/linux-macos/mac_quarantine_removal.yaral) | SIEM + EDR |
| [T1553.004](https://attack.mitre.org/techniques/T1553/004/) | Direct | [Certutil requests adding a CER file from a temporary path to a root trust store.](../google-secops-yaral/windows-endpoint/certutil_temp_cer_root_store_add_request.yaral) | SIEM + EDR |
| [T1563.002](https://attack.mitre.org/techniques/T1563/002/) | Partial | [A numbered terminal session is redirected to the console.](../google-secops-yaral/windows-endpoint/rdp_console_redirect.yaral) | SIEM + EDR |
| [T1578.005](https://attack.mitre.org/techniques/T1578/005/) | Direct | [An EC2 instance metadata configuration request permits tokenless access.](../google-secops-yaral/cloud-infrastructure/instance_token_downgrade.yaral) | SIEM Only |
| [T1613](https://attack.mitre.org/techniques/T1613/) | Direct | [One unexpected principal lists pods, nodes and namespaces across a cluster in five minutes.](../google-secops-yaral/containers-kubernetes/cluster_inventory.yaral) | SIEM Only |
| [T1666](https://attack.mitre.org/techniques/T1666/) | Direct | [An unexpected AWS principal moves an account between organizational units.](../google-secops-yaral/cloud-infrastructure/organization_move.yaral) | SIEM Only |
| [T1667](https://attack.mitre.org/techniques/T1667/) | Partial | [A mailbox receives at least 150 distinct inbound messages from 50 senders in five minutes.](../google-secops-yaral/email-security/inbound_mail_flood.yaral) | SIEM Only |
| [T1685.001](https://attack.mitre.org/techniques/T1685/001/) | Direct | [Event utility requests disabling the PowerShell Operational channel.](../google-secops-yaral/windows-endpoint/disable_powershell_log.yaral) | SIEM + EDR |
| [T1685.006](https://attack.mitre.org/techniques/T1685/006/) | Direct | [File utility requests zero length for the active authentication log.](../google-secops-yaral/linux-macos/truncate_auth_log.yaral) | SIEM + EDR |
| [T1690](https://attack.mitre.org/techniques/T1690/) | Direct | [Environment utility starts interactive Bash with history directed to the null device.](../google-secops-yaral/linux-macos/shell_null_history.yaral) | SIEM + EDR |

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
| [T1021.001 Remote Desktop Protocol](https://attack.mitre.org/techniques/T1021/001/) | Direct | One account and IP establish remote interactive logons to four Windows hosts | [YARA-L](../google-secops-yaral/identity-saas/rdp_success_fanout.yaral) |
| [T1021.004 SSH](https://attack.mitre.org/techniques/T1021/004/) | Direct | One source and account log in successfully to six SSH servers in five minutes | [YARA-L](../google-secops-yaral/vpn-remote-access/ssh_success_fanout.yaral) |
| [T1114.002 Remote Email Collection](https://attack.mitre.org/techniques/T1114/002/) | Direct | One Exchange actor accesses five distinct mailboxes in fifteen minutes | [YARA-L](../google-secops-yaral/email-security/exchange_multi_mailbox.yaral) |
| [T1127.001 MSBuild](https://attack.mitre.org/techniques/T1127/001/) | Partial | MSBuild references a project under a temporary Windows path | [YARA-L](../google-secops-yaral/windows-endpoint/msbuild_temp_project.yaral) · [Falcon](../crowdstrike-cql/windows-endpoint/msbuild_temp_project.cql) · [S1](../sentinelone-dv/windows-endpoint/msbuild_temp_project.s1ql) |
| [T1218.007 Msiexec](https://attack.mitre.org/techniques/T1218/007/) | Direct | Windows Installer requests a remote MSI with reduced UI | [YARA-L](../google-secops-yaral/windows-endpoint/msiexec_remote_quiet.yaral) · [Falcon](../crowdstrike-cql/windows-endpoint/msiexec_remote_quiet.cql) · [S1](../sentinelone-dv/windows-endpoint/msiexec_remote_quiet.s1ql) |
| [T1219.001 IDE Tunneling](https://attack.mitre.org/techniques/T1219/001/) | Direct | VS Code CLI requests persistent remote tunnel service installation | [YARA-L](../google-secops-yaral/windows-endpoint/ide_tunnel_service.yaral) · [Falcon](../crowdstrike-cql/windows-endpoint/ide_tunnel_service.cql) · [S1](../sentinelone-dv/windows-endpoint/ide_tunnel_service.s1ql) |
| [T1484.001 Group Policy Modification](https://attack.mitre.org/techniques/T1484/001/) | Direct | A Group Policy object has a path or extension attribute modified | [YARA-L](../google-secops-yaral/identity-saas/gpo_extension_change.yaral) |
| [T1485.001 Lifecycle-Triggered Deletion](https://attack.mitre.org/techniques/T1485/001/) | Partial | S3 lifecycle configuration references one-day expiration | [YARA-L](../google-secops-yaral/cloud-infrastructure/s3_lifecycle_expiry.yaral) |
| [T1546.007 Netsh Helper DLL](https://attack.mitre.org/techniques/T1546/007/) | Direct | Netsh requests registration of a helper library | [YARA-L](../google-secops-yaral/windows-endpoint/netsh_helper.yaral) · [Falcon](../crowdstrike-cql/windows-endpoint/netsh_helper.cql) · [S1](../sentinelone-dv/windows-endpoint/netsh_helper.s1ql) |
| [T1546.017 Udev Rules](https://attack.mitre.org/techniques/T1546/017/) | Partial | Linux copy references a temporary file and a udev rule directory | [YARA-L](../google-secops-yaral/linux-macos/udev_rule_copy.yaral) · [Falcon](../crowdstrike-cql/linux-macos/udev_rule_copy.cql) · [S1](../sentinelone-dv/linux-macos/udev_rule_copy.s1ql) |
| [T1547.013 XDG Autostart Entries](https://attack.mitre.org/techniques/T1547/013/) | Partial | Linux copy references temporary storage and an XDG autostart entry | [YARA-L](../google-secops-yaral/linux-macos/xdg_autostart_copy.yaral) · [Falcon](../crowdstrike-cql/linux-macos/xdg_autostart_copy.cql) · [S1](../sentinelone-dv/linux-macos/xdg_autostart_copy.s1ql) |
| [T1555.001 Keychain](https://attack.mitre.org/techniques/T1555/001/) | Direct | The macOS security utility requests a decrypted keychain dump | [YARA-L](../google-secops-yaral/linux-macos/keychain_dump.yaral) · [Falcon](../crowdstrike-cql/linux-macos/keychain_dump.cql) · [S1](../sentinelone-dv/linux-macos/keychain_dump.s1ql) |
| [T1558.004 AS-REP Roasting](https://attack.mitre.org/techniques/T1558/004/) | Partial | One source requests successful Kerberos tickets without preauthentication for three accounts | [YARA-L](../google-secops-yaral/identity-saas/asrep_no_preauth.yaral) |
| [T1560.001 Archive via Utility](https://attack.mitre.org/techniques/T1560/001/) | Partial | 7-Zip requests password protected archive creation involving Documents | [YARA-L](../google-secops-yaral/windows-endpoint/archive_sensitive_files.yaral) · [Falcon](../crowdstrike-cql/windows-endpoint/archive_sensitive_files.cql) · [S1](../sentinelone-dv/windows-endpoint/archive_sensitive_files.s1ql) |
| [T1567.001 Exfiltration to Code Repository](https://attack.mitre.org/techniques/T1567/001/) | Direct | DLP confirms a completed sensitive file upload to an unmanaged code repository | [YARA-L](../google-secops-yaral/database-dlp-storage/external_repo_upload.yaral) |
| [T1567.004 Exfiltration Over Webhook](https://attack.mitre.org/techniques/T1567/004/) | Partial | An allowed outbound Discord webhook POST sends at least one MiB and receives a success status | [YARA-L](../google-secops-yaral/web-proxy/webhook_upload.yaral) |
| [T1578.001 Create Snapshot](https://attack.mitre.org/techniques/T1578/001/) | Partial | Azure requests writes to five distinct snapshot resources within ten minutes | [YARA-L](../google-secops-yaral/cloud-infrastructure/azure_snapshot_fanout.yaral) |
| [T1578.003 Delete Cloud Instance](https://attack.mitre.org/techniques/T1578/003/) | Direct | One actor requests deletion of five distinct Compute Engine instances | [YARA-L](../google-secops-yaral/cloud-infrastructure/gcp_compute_delete.yaral) |
| [T1602.002 Network Device Configuration Dump](https://attack.mitre.org/techniques/T1602/002/) | Direct | A network operator requests configurations on five devices in five minutes | [YARA-L](../google-secops-yaral/network-firewall/network_config_sweep.yaral) |
| [T1619 Cloud Storage Object Discovery](https://attack.mitre.org/techniques/T1619/) | Direct | A caller requests object listings across ten S3 buckets | [YARA-L](../google-secops-yaral/cloud-infrastructure/aws_bucket_listing.yaral) |
| [T1621 Multi-Factor Authentication Request Generation](https://attack.mitre.org/techniques/T1621/) | Partial | Five distinct rejected push notifications target one user in five minutes | [YARA-L](../google-secops-yaral/identity-saas/mfa_push_denials.yaral) |
| [T1686.003 Windows Host Firewall](https://attack.mitre.org/techniques/T1686/003/) | Direct | Netsh requests disabling all Windows firewall profiles | [YARA-L](../google-secops-yaral/windows-endpoint/firewall_all_off.yaral) · [Falcon](../crowdstrike-cql/windows-endpoint/firewall_all_off.cql) · [S1](../sentinelone-dv/windows-endpoint/firewall_all_off.s1ql) |
| [T1688 Safe Mode Boot](https://attack.mitre.org/techniques/T1688/) | Direct | Boot configuration requests minimal Safe Mode | [YARA-L](../google-secops-yaral/windows-endpoint/safeboot_config.yaral) · [Falcon](../crowdstrike-cql/windows-endpoint/safeboot_config.cql) · [S1](../sentinelone-dv/windows-endpoint/safeboot_config.s1ql) |
| [T1698 Indirect Prompt Injection](https://attack.mitre.org/techniques/T1698/) | Direct | A gateway allows a positive injection finding attributed to retrieved or external content | [YARA-L](../google-secops-yaral/ai-ml-threats/indirect_prompt_injection.yaral) |
| [T1699 Direct Prompt Injection](https://attack.mitre.org/techniques/T1699/) | Direct | A gateway allows a positive injection finding attributed to user input | [YARA-L](../google-secops-yaral/ai-ml-threats/direct_prompt_injection.yaral) |
