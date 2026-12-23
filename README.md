# Detection rules

544 Google SecOps rules across 19 categories. **366 SIEM Only** rules use centralized logs or vendor verdicts. **178 SIEM + EDR** rules have host searches for both Falcon LogScale and SentinelOne legacy Deep Visibility. Validate with representative positive and negative events before enabling alerts.

| Log source | SIEM Only | SIEM + EDR | Total |
|---|---:|---:|---:|
| ai-ml-threats | 47 | 8 | 55 |
| cloud-infrastructure | 28 | 0 | 28 |
| containers-kubernetes | 12 | 4 | 16 |
| database-dlp-storage | 17 | 4 | 21 |
| dns | 11 | 0 | 11 |
| email-security | 20 | 2 | 22 |
| endpoint-alerts | 24 | 0 | 24 |
| identity-saas | 50 | 0 | 50 |
| linux-macos | 0 | 54 | 54 |
| metrics-aggregations | 35 | 0 | 35 |
| network-firewall | 20 | 0 | 20 |
| secrets-pam | 11 | 0 | 11 |
| source-control | 13 | 0 | 13 |
| threat-intel | 12 | 0 | 12 |
| virtualization | 14 | 0 | 14 |
| vpn-remote-access | 22 | 4 | 26 |
| waf-load-balancer | 15 | 0 | 15 |
| web-proxy | 14 | 0 | 14 |
| windows-endpoint | 1 | 102 | 103 |

## Repository-wide Enterprise ATT&CK v20.1 coverage

[Audit, gaps and rollout](attack/README.md) · [706-row matrix](kill-chain/coverage.csv) · [Navigator layer](kill-chain/navigator.json) · [Per-tactic totals](attack/tactics.csv) · [Rule inventory](attack/families.csv)

The audit credits **319 of 706 exact IDs** from [MITRE Enterprise ATT&CK v20.1](https://github.com/mitre-attack/attack-stix-data/blob/master/enterprise-attack/enterprise-attack-20.1.json). There are **131 direct**, **188 partial-only** and **387 unmapped** IDs. Tactic totals overlap. Translations, sub-techniques and broad family labels do not earn additional parent credit. Green indicates a direct observation, amber indicates an investigative lead and uncolored IDs lack exact evidence. Visibility does not establish attack success or prevention.

The [final three P1 IDs](attack/p1-3.csv) now have partial SecOps mappings. **No P1 IDs remain unmapped.** All three depend on specialized collection. Review the [deployment gates](attack/README.md#review-of-3-p1-gaps) before counting operational coverage.

The [5-ID review](attack/p1-5.csv) adds SecOps rules for SSH session reuse and application passwords on compromised accounts. Check [collection requirements](attack/README.md#review-of-5-p1-gaps). That review left 3 P1 gaps.

The [7-ID review](attack/p1-7.csv) adds SecOps detections for scripted Outlook forms and missed automated defenses after prompt injection. Check [feed requirements](attack/README.md#review-of-7-p1-gaps). That review left 5 P1 gaps.

The [9-ID review](attack/p1-9.csv) adds two SecOps detections for unexpected macOS library and Windows executable resolution. Check [inventory requirements](attack/README.md#review-of-9-p1-gaps). That review left 7 P1 gaps.

The [11-ID review](attack/p1-11.csv) adds two SecOps correlations for Windows installer and service executable replacement. Verify the [inventory and collection requirements](attack/README.md#review-of-11-p1-gaps). That review left 9 P1 gaps.

The [13-ID review](attack/p1-13.csv) adds two SecOps detections requiring [central enrichment](attack/README.md#review-of-13-p1-gaps). That review left 11 P1 gaps.

The [15-ID review](attack/p1-15.csv) adds two SIEM-only Defender for Identity alert selections. Verify [source and asset mapping](attack/README.md#review-of-15-p1-gaps) before deployment. That review left 13 P1 gaps.

The [17-ID review](attack/p1-17.csv) adds Windows and Linux container process detections for all three platforms. See the [deployment guide](attack/README.md#review-of-17-p1-gaps). That review left 15 P1 gaps.

The [20-ID review](attack/p1-20.csv) adds three Windows injection leads on all three platforms. See the [validation guide](attack/README.md#review-of-20-p1-gaps). That review left 17 P1 gaps.

The [24-ID P1 review](attack/p1-24.csv) adds three Windows families and one macOS family on Google SecOps, Falcon and SentinelOne. See the [deployment guide](attack/README.md#review-of-24-p1-gaps) for validation steps. That review left 20 P1 gaps.

The [29-ID P1 review](attack/p1-29.csv) adds five Windows process detections across Google SecOps, Falcon and SentinelOne. Check the [validation guide](attack/README.md#review-of-29-p1-gaps) for evidence needed to confirm each lead. That review left 24 P1 gaps.

The [33-ID P1 review](attack/p1-33.csv) adds four process detections across Google SecOps, Falcon and SentinelOne. Read the [validation guide](attack/README.md#review-of-33-p1-gaps) before enabling them. That review left 29 P1 gaps.

The [37-ID P1 review](attack/p1-37.csv) adds two Windows command-line families for all three platforms and two SecOps correlations or enriched audit selections. Read the [collection requirements](attack/README.md#review-of-37-p1-gaps) before deployment. That review left 33 P1 gaps.

The [43-ID P1 review](attack/p1-43.csv) adds three endpoint families and three centralized detections. See the [deployment guide](attack/README.md#review-of-43-p1-gaps) for required enrichment and controls. That review left 37 P1 gaps.

The [50-ID P1 review](attack/p1-50.csv) adds five endpoint families across all three platforms and two centralized SecOps detections. The [deployment guide](attack/README.md#review-of-50-p1-gaps) describes the evidence needed for process image replacement and SAML signer anomalies. The register identifies the 43 gaps deferred at that point.

The [59-ID P1 review](attack/p1-59.csv) adds nine families. Five use host process telemetry on all three platforms and four require centralized evidence. Review the [deployment and replay requirements](attack/README.md#review-of-59-p1-gaps) before activation. The register records prerequisites for the 50 IDs deferred at that stage.

The [74-ID P1 review](attack/p1-74.csv) adds 15 families. Ten have Falcon and SentinelOne process searches. Five use network, virtualization, identity and DLP records in SecOps. Review [sensor prerequisites](attack/README.md#review-of-74-p1-gaps) before deployment. The register documents evidence needed for the 59 P1 IDs deferred at that point.

The [95-ID P1 review](attack/p1-95.csv) added **20 detection families** and mapped the existing Mavinject family to DLL injection. Twelve new process detections have Falcon and SentinelOne translations. Eight correlations and audit rules require centralized data. Read the [deployment notes](attack/README.md#review-of-95-p1-gaps) before rollout. That pass left 74 P1 IDs for review.

The [115-ID follow-up](attack/p1-followup.csv) added **20 detection families**. Twelve use Windows or Unix process events across all three platforms. Eight depend on centralized identity, directory, GitHub, WAF, DLP or remote access telemetry. Review [deployment requirements and test cases](attack/README.md#p1-follow-up) first. That pass left 95 P1 IDs for review.

The [137-ID P1 review](attack/p1-review.csv) added **22 families**. Thirteen cover Windows, Linux and macOS on all three platforms. Nine use identity, cloud, DLP and AI agent records in SecOps. The [deployment guide](attack/README.md#p1-review) covers required lists, normalization and validation. This first pass left 115 IDs for follow-up.

The [545-ID review](attack/gap-review.csv) selected **21 families**. Fourteen pair Windows, Linux or macOS process events with Falcon and SentinelOne searches. Seven use central AWS, Kubernetes, Active Directory or mail telemetry. Start with [deployment prerequisites and validation](attack/README.md#review-of-545-unmapped-ids). The remaining 387 IDs include 85 parent techniques evaluated separately from their children.

The **LSA Secrets T1003.004** family detects registry read attempts in SecOps, Falcon and SentinelOne. Two SIEM-only correlations cover **Exploitation of Remote Services T1210** and **Spearphishing Voice T1566.004** with partial evidence. They require internal IDS or voice security feeds joined to endpoint events. Review the [reference lists and validation examples](attack/README.md#registry-reads-internal-exploitation-and-voice-phishing) before rollout.

Five additional families cover **WinRM T1021.006** directly and provide partial evidence for **process injection T1055**, **Golden Ticket T1558.001**, **session cookie replay T1550.004** and **exfiltration over C2 T1041**. Only WinRM and remote thread creation have endpoint translations. Review the [sensor prerequisites and replay checks](attack/README.md#five-priority-techniques) before deployment. The cookie and C2 correlations require site-specific normalization and reference lists.

The initial 25 v20_ detections cover 23 previously uncredited IDs and strengthen two partial mappings. Fifteen rely on central telemetry. Ten include process searches for both EDRs. Prioritize identity fan-out, host defense impairment and privileged cloud changes. Confirm the [field and reference list requirements](attack/README.md#deployment) before enabling alerts.

Run python check_rules.py, python attack/test_p1.py, python attack/test_followup.py, python attack/test_p1_95.py, python attack/test_p1_74.py, python attack/test_p1_59.py, python attack/test_p1_50.py, python attack/test_p1_43.py, python attack/test_p1_37.py, python attack/test_p1_33.py, python attack/test_p1_29.py, python attack/test_p1_24.py, python attack/test_p1_20.py, python attack/test_p1_17.py, python attack/test_p1_15.py, python attack/test_p1_13.py, python attack/test_p1_11.py, python attack/test_p1_9.py, python attack/test_p1_7.py, python attack/test_p1_5.py, python attack/test_p1_3.py and python attack/build.py --check from the repository root. After reviewing new mappings run python attack/build.py to regenerate the repository matrix, layer, family inventory and tactic totals. The separate Kill Chain package remains a fixed subset.

## Cyber Kill Chain deployment pack

[Browse by stage and technology](kill-chain/README.md) · [Rule inventory](kill-chain/inventory.csv) · [Pack matrix](kill-chain/pack-coverage.csv) · [Pack layer](kill-chain/pack-navigator.json)

The 64 ckc_ families are included in the counts above. Their Sigma definitions live under kill-chain. Native versions remain in the platform directories. Review source prerequisites and overlapping rules before enabling alerts.

## Changes and deployment notes

See the [AI/ML audit and deployment guide](AI_ML_AUDIT.md) for required lists, parser coverage, test cases and migration notes.

- Merged overlapping cloud, email, edge, network and application folders. Consolidated seven redundant variants covering audit tampering, public storage, mailbox forwarding, country changes, long DNS names, lateral scans and raw IP downloads. The network scan counts distinct private IPv4 destinations. Private range exclusions alone do not establish Internet origin.
- Repaired match bindings, enum comparisons, numeric alternatives, file move events and missing thresholds. Added country, destination, account and byte aggregation. Negated IdP matches require nonempty identities and complete IdP ingestion. Correlation windows indicate co-occurrence unless an explicit ordering constraint exists. Treat appliance names as investigation hypotheses. Each rule starts with a description, CVE status, severity and any existing ATT&CK mapping. A linked CVE provides investigation context only. A match does not confirm exploitation. For legacy query editors that reject // comments, paste the query below the blank line.
- Kept RC4 ticket bursts in AD audit logs and recovery inhibition in endpoint telemetry. Split SQL audit from SQL Server child shells. Added token-read process searches, mailbox audit disablement and successful outbound requests for exposed repository secrets.
- Added ten rules each for GitHub JSON audit actions, vCenter events, CyberArk PAM English audit messages, Defender threat verdicts and local IOC lists. The existing vCenter correlation also moved to virtualization. These are selected source categories from the [Google parser catalog](https://docs.cloud.google.com/chronicle/docs/ingestion/parser-list/supported-default-parsers). Confirm mappings for [GitHub](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/github), [vCenter](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/vmware-vcenter), [CyberArk](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/cyberark-pam) and [Defender](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/microsoft-defender-endpoint). Review planned maintenance and approved admins before alerting on changes.
- Populate exact-match SecOps STRING lists named malicious_domains, malicious_ips, malicious_urls, malicious_senders, malicious_sha256, malicious_agents, anonymizer_ips, unapproved_resolvers and workstation_ips. Normalize values to match ingested UDM fields and expire stale intelligence. No sample indicators are bundled.
- Falcon searches use cid and process image fields. File coverage varies by sensor and path normalization. Legacy S1 queries use literal Windows separators and forward slashes for Unix. EDR searches can represent one observable stage, such as IIS child execution, driver service creation, browser store command lines or a BLF write. For secondary drives and ransomware extensions use 50 and 10 events respectively per host in 15 minutes. Apply the interval in Falcon and aggregate S1 results separately. Drive letters alone cannot identify USB devices.
- Run python check_rules.py from this directory with Python 3.10+. It checks structure, binding, regex compatibility with Python, paired paths, counts and links. It does not compile vendor syntax, verify live field population or measure false positives.

## OWASP LLM and MITRE ATLAS coverage

The [54 AI/ML rules](google-secops-yaral/ai-ml-threats/) include 46 SIEM-only detections and eight paired endpoint hunts. The review added ten SIEM-only rules and two vLLM process hunts for all three platforms. Check the [deployment guide](AI_ML_AUDIT.md#framework-review) before enabling them.

The table uses the [OWASP 2026 LLM Top 10](https://genai.owasp.org/top-10-for-llm-applications-2026/) with the closest 2025 category for migration. [MITRE ATLAS 2026.11](https://github.com/mitre-atlas/atlas-data/blob/main/dist/v6/ATLAS-2026.11.yaml) describes adversary behavior. The IDs below identify related techniques. A risk indicator alone cannot establish that an adversary used the technique.

| 2026 | 2025 | Signal and remaining limit | Related ATLAS |
|---|---|---|---|
| LLM01 Prompt injection | 01 | Existing gateway verdict and subsequent sensitive tool call. Misses attacks the gateway does not classify. | AML.T0051, AML.T0053 |
| LLM02 Sensitive information disclosure | 02 | New response DLP finding complements outbound uploads. Requires output inspection. | AML.T0024 |
| LLM03 Excessive agency | 06 | New Bedrock action group changes outside approved publishers. Existing sensitive tool and key activity. Check effective permissions. | AML.T0081, AML.T0053 |
| LLM04 Supply chain | 03 | New vLLM remote code trust setting shows exposure. Artifact integrity still requires provenance checks. | AML.T0010.003 |
| LLM05 Data and model poisoning | 04 | New unapproved S3 training writes and Bedrock knowledge base changes. Content and weights need separate validation. | AML.T0020, AML.T0070 |
| LLM06 Unbounded consumption | 10 | New inference throttling burst plus existing discovery and inference sequences. Slow cost abuse requires billing or token telemetry. | AML.T0034.000 |
| LLM07 Misinformation | 09 | New repeated grounding failures on allowed responses. Grounding is a quality signal, not a fact check. | No direct attribution |
| LLM08 Hidden context exposure | 07 | New protected system instruction canary in permitted output. Does not cover paraphrases or all memory exposure. | AML.T0085.003 |
| LLM09 Vector and embedding weaknesses | 08 | New S3 Vectors reads and mutations outside approved identities. Tenant isolation and poisoned embeddings require retrieval evidence. | AML.T0085.000, AML.T0070 |
| LLM10 Improper output handling | 05 | New failed validation at an allowed execution boundary and a vLLM demo tool exposure hunt. Neither proves execution. | No direct attribution |

The review prioritizes production signals available to defenders. It does not claim full ATLAS coverage. Model extraction, training membership inference, malicious weights and agent memory manipulation need additional evidence. The complete index below links each implementation.

## Complete rule index

| Category | Rule | Deployment | Google SecOps | Falcon | SentinelOne |
|---|---|---|---|---|---|
| ai-ml-threats | ai_agent_cli_permission_bypass | SIEM + EDR | [YARA-L](google-secops-yaral/ai-ml-threats/ai_agent_cli_permission_bypass.yaral) | [CQL](crowdstrike-cql/ai-ml-threats/ai_agent_cli_permission_bypass.cql) | [S1](sentinelone-dv/ai-ml-threats/ai_agent_cli_permission_bypass.s1ql) |
| ai-ml-threats | ai_agent_cloud_key_creation | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_agent_cloud_key_creation.yaral) | — | — |
| ai-ml-threats | ai_agent_secret_read_fanout | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_agent_secret_read_fanout.yaral) | — | — |
| ai-ml-threats | ai_agent_secret_then_shadow_ai | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_agent_secret_then_shadow_ai.yaral) | — | — |
| ai-ml-threats | ai_autonomous_adaptive_probing_loop | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_autonomous_adaptive_probing_loop.yaral) | — | — |
| ai-ml-threats | ai_bedrock_agent_tool_change | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_bedrock_agent_tool_change.yaral) | — | — |
| ai-ml-threats | ai_bedrock_discovery_then_inference | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_bedrock_discovery_then_inference.yaral) | — | — |
| ai-ml-threats | ai_bedrock_guardrail_delete | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_bedrock_guardrail_delete.yaral) | — | — |
| ai-ml-threats | ai_bedrock_invocation_logging_delete | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_bedrock_invocation_logging_delete.yaral) | — | — |
| ai-ml-threats | ai_bedrock_knowledge_base_mutation | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_bedrock_knowledge_base_mutation.yaral) | — | — |
| ai-ml-threats | ai_bedrock_logging_change_then_inference | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_bedrock_logging_change_then_inference.yaral) | — | — |
| ai-ml-threats | ai_cli_bedrock_logging_or_guardrail_delete | SIEM + EDR | [YARA-L](google-secops-yaral/ai-ml-threats/ai_cli_bedrock_logging_or_guardrail_delete.yaral) | [CQL](crowdstrike-cql/ai-ml-threats/ai_cli_bedrock_logging_or_guardrail_delete.cql) | [S1](sentinelone-dv/ai-ml-threats/ai_cli_bedrock_logging_or_guardrail_delete.s1ql) |
| ai-ml-threats | ai_cloud_agent_baseline_deviation | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_cloud_agent_baseline_deviation.yaral) | — | — |
| ai-ml-threats | ai_coordinated_multi_plane_orchestration | SIEM + EDR | [YARA-L](google-secops-yaral/ai-ml-threats/ai_coordinated_multi_plane_orchestration.yaral) | [CQL](crowdstrike-cql/ai-ml-threats/ai_coordinated_multi_plane_orchestration.cql) | [S1](sentinelone-dv/ai-ml-threats/ai_coordinated_multi_plane_orchestration.s1ql) |
| ai-ml-threats | ai_hidden_context_canary_returned | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_hidden_context_canary_returned.yaral) | — | — |
| ai-ml-threats | ai_human_impossible_speed_interactive_automation | SIEM + EDR | [YARA-L](google-secops-yaral/ai-ml-threats/ai_human_impossible_speed_interactive_automation.yaral) | [CQL](crowdstrike-cql/ai-ml-threats/ai_human_impossible_speed_interactive_automation.cql) | [S1](sentinelone-dv/ai-ml-threats/ai_human_impossible_speed_interactive_automation.s1ql) |
| ai-ml-threats | ai_inference_throttle_burst | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_inference_throttle_burst.yaral) | — | — |
| ai-ml-threats | ai_iot_fleet_command_burst_synthetic_egress | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_iot_fleet_command_burst_synthetic_egress.yaral) | — | — |
| ai-ml-threats | ai_llm_sensitive_upload_allowed | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_llm_sensitive_upload_allowed.yaral) | — | — |
| ai-ml-threats | ai_llm_sensitive_upload_blocked | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_llm_sensitive_upload_blocked.yaral) | — | — |
| ai-ml-threats | ai_machine_identity_out_of_scope_api_abuse | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_machine_identity_out_of_scope_api_abuse.yaral) | — | — |
| ai-ml-threats | ai_mcp_remote_server_registration | SIEM + EDR | [YARA-L](google-secops-yaral/ai-ml-threats/ai_mcp_remote_server_registration.yaral) | [CQL](crowdstrike-cql/ai-ml-threats/ai_mcp_remote_server_registration.cql) | [S1](sentinelone-dv/ai-ml-threats/ai_mcp_remote_server_registration.s1ql) |
| ai-ml-threats | ai_mcp_sensitive_tool_unapproved_server | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_mcp_sensitive_tool_unapproved_server.yaral) | — | — |
| ai-ml-threats | ai_mcp_server_config_write | SIEM + EDR | [YARA-L](google-secops-yaral/ai-ml-threats/ai_mcp_server_config_write.yaral) | [CQL](crowdstrike-cql/ai-ml-threats/ai_mcp_server_config_write.cql) | [S1](sentinelone-dv/ai-ml-threats/ai_mcp_server_config_write.s1ql) |
| ai-ml-threats | ai_ml_registry_training_data_bulk_access | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_ml_registry_training_data_bulk_access.yaral) | — | — |
| ai-ml-threats | ai_model_manipulation_guardrail_probe_burst | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_model_manipulation_guardrail_probe_burst.yaral) | — | — |
| ai-ml-threats | ai_openai_key_creation_burst | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_openai_key_creation_burst.yaral) | — | — |
| ai-ml-threats | ai_openai_limit_change_then_key | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_openai_limit_change_then_key.yaral) | — | — |
| ai-ml-threats | ai_openai_project_removal_burst | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_openai_project_removal_burst.yaral) | — | — |
| ai-ml-threats | ai_openai_service_account_then_key | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_openai_service_account_then_key.yaral) | — | — |
| ai-ml-threats | ai_ot_ics_algorithmic_control_loop_anomaly | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_ot_ics_algorithmic_control_loop_anomaly.yaral) | — | — |
| ai-ml-threats | ai_output_unsafe_sink_allowed | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_output_unsafe_sink_allowed.yaral) | — | — |
| ai-ml-threats | ai_prompt_injection_allowed | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_prompt_injection_allowed.yaral) | — | — |
| ai-ml-threats | ai_prompt_injection_then_sensitive_tool | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_prompt_injection_then_sensitive_tool.yaral) | — | — |
| ai-ml-threats | ai_response_grounding_failures | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_response_grounding_failures.yaral) | — | — |
| ai-ml-threats | ai_response_sensitive_data_allowed | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_response_sensitive_data_allowed.yaral) | — | — |
| ai-ml-threats | ai_shadow_ai_large_upload | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_shadow_ai_large_upload.yaral) | — | — |
| ai-ml-threats | ai_shadow_ai_repeated_uploads | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_shadow_ai_repeated_uploads.yaral) | — | — |
| ai-ml-threats | ai_synthetic_identity_rapid_sensitive_access | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_synthetic_identity_rapid_sensitive_access.yaral) | — | — |
| ai-ml-threats | ai_training_artifact_write | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_training_artifact_write.yaral) | — | — |
| ai-ml-threats | ai_vector_bulk_read | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_vector_bulk_read.yaral) | — | — |
| ai-ml-threats | ai_vector_index_mutation | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_vector_index_mutation.yaral) | — | — |
| ai-ml-threats | ai_vertex_discovery_then_inference | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_vertex_discovery_then_inference.yaral) | — | — |
| ai-ml-threats | ai_vertex_model_export | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_vertex_model_export.yaral) | — | — |
| ai-ml-threats | ai_vertex_undeploy_burst | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_vertex_undeploy_burst.yaral) | — | — |
| ai-ml-threats | ai_vertex_upload_then_deploy | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ai_vertex_upload_then_deploy.yaral) | — | — |
| ai-ml-threats | ai_vllm_demo_tools_enabled | SIEM + EDR | [YARA-L](google-secops-yaral/ai-ml-threats/ai_vllm_demo_tools_enabled.yaral) | [CQL](crowdstrike-cql/ai-ml-threats/ai_vllm_demo_tools_enabled.cql) | [S1](sentinelone-dv/ai-ml-threats/ai_vllm_demo_tools_enabled.s1ql) |
| ai-ml-threats | ai_vllm_remote_code_enabled | SIEM + EDR | [YARA-L](google-secops-yaral/ai-ml-threats/ai_vllm_remote_code_enabled.yaral) | [CQL](crowdstrike-cql/ai-ml-threats/ai_vllm_remote_code_enabled.cql) | [S1](sentinelone-dv/ai-ml-threats/ai_vllm_remote_code_enabled.s1ql) |
| ai-ml-threats | ckc_bedrock_cost | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ckc_bedrock_cost.yaral) | — | — |
| ai-ml-threats | ckc_openai_service_accounts | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ckc_openai_service_accounts.yaral) | — | — |
| ai-ml-threats | ckc_vertex_cost | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/ckc_vertex_cost.yaral) | — | — |
| ai-ml-threats | p1_agent_sensitive_delivery | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/p1_agent_sensitive_delivery.yaral) | — | — |
| ai-ml-threats | review_injection_defense_omission | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/review_injection_defense_omission.yaral) | — | — |
| ai-ml-threats | v20_direct_prompt_injection | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/v20_direct_prompt_injection.yaral) | — | — |
| ai-ml-threats | v20_indirect_prompt_injection | SIEM Only | [YARA-L](google-secops-yaral/ai-ml-threats/v20_indirect_prompt_injection.yaral) | — | — |
| cloud-infrastructure | azure_apim_secret_access | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/azure_apim_secret_access.yaral) | â€” | â€” |
| cloud-infrastructure | ckc_delete_backup | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/ckc_delete_backup.yaral) | — | — |
| cloud-infrastructure | ckc_diagnostics_delete | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/ckc_diagnostics_delete.yaral) | — | — |
| cloud-infrastructure | ckc_login_profile | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/ckc_login_profile.yaral) | — | — |
| cloud-infrastructure | ckc_root_access | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/ckc_root_access.yaral) | — | — |
| cloud-infrastructure | ckc_service_account_key | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/ckc_service_account_key.yaral) | — | — |
| cloud-infrastructure | ckc_stop_trail | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/ckc_stop_trail.yaral) | — | — |
| cloud-infrastructure | ckc_vm_run_command | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/ckc_vm_run_command.yaral) | — | — |
| cloud-infrastructure | cloud_assume_role_cross_account_sts | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/cloud_assume_role_cross_account_sts.yaral) | â€” | â€” |
| cloud-infrastructure | cloud_audit_logging_disabled_or_tampered | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/cloud_audit_logging_disabled_or_tampered.yaral) | â€” | â€” |
| cloud-infrastructure | cloud_ec2_vm_compute_instance_mass_launch | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/cloud_ec2_vm_compute_instance_mass_launch.yaral) | â€” | â€” |
| cloud-infrastructure | cloud_guardduty_or_security_center_disabled | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/cloud_guardduty_or_security_center_disabled.yaral) | â€” | â€” |
| cloud-infrastructure | cloud_iam_user_or_access_key_created | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/cloud_iam_user_or_access_key_created.yaral) | â€” | â€” |
| cloud-infrastructure | cloud_kms_key_scheduled_deletion_or_disable | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/cloud_kms_key_scheduled_deletion_or_disable.yaral) | â€” | â€” |
| cloud-infrastructure | cloud_nhi_anomalous_auth_discovery | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/cloud_nhi_anomalous_auth_discovery.yaral) | â€” | â€” |
| cloud-infrastructure | cloud_public_storage_bucket_or_snapshot_exposure | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/cloud_public_storage_bucket_or_snapshot_exposure.yaral) | â€” | â€” |
| cloud-infrastructure | cloud_root_account_console_login | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/cloud_root_account_console_login.yaral) | â€” | â€” |
| cloud-infrastructure | cloud_secrets_manager_or_keyvault_bulk_read | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/cloud_secrets_manager_or_keyvault_bulk_read.yaral) | â€” | â€” |
| cloud-infrastructure | cloud_security_group_open_ingress_0_0_0_0 | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/cloud_security_group_open_ingress_0_0_0_0.yaral) | â€” | â€” |
| cloud-infrastructure | gap_instance_token_downgrade | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/gap_instance_token_downgrade.yaral) | — | — |
| cloud-infrastructure | gap_organization_move | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/gap_organization_move.yaral) | — | — |
| cloud-infrastructure | gap_ssm_session | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/gap_ssm_session.yaral) | — | — |
| cloud-infrastructure | p1_external_backup_copy | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/p1_external_backup_copy.yaral) | — | — |
| cloud-infrastructure | p1_traffic_mirror_session | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/p1_traffic_mirror_session.yaral) | — | — |
| cloud-infrastructure | v20_aws_bucket_listing | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/v20_aws_bucket_listing.yaral) | — | — |
| cloud-infrastructure | v20_azure_snapshot_fanout | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/v20_azure_snapshot_fanout.yaral) | — | — |
| cloud-infrastructure | v20_gcp_compute_delete | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/v20_gcp_compute_delete.yaral) | — | — |
| cloud-infrastructure | v20_s3_lifecycle_expiry | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/v20_s3_lifecycle_expiry.yaral) | — | — |
| containers-kubernetes | ckc_cluster_admin_binding | SIEM Only | [YARA-L](google-secops-yaral/containers-kubernetes/ckc_cluster_admin_binding.yaral) | — | — |
| containers-kubernetes | ckc_exec_shell | SIEM Only | [YARA-L](google-secops-yaral/containers-kubernetes/ckc_exec_shell.yaral) | — | — |
| containers-kubernetes | gap_cluster_inventory | SIEM Only | [YARA-L](google-secops-yaral/containers-kubernetes/gap_cluster_inventory.yaral) | — | — |
| containers-kubernetes | gap_kubernetes_cronjob | SIEM Only | [YARA-L](google-secops-yaral/containers-kubernetes/gap_kubernetes_cronjob.yaral) | — | — |
| containers-kubernetes | k8s_anonymous_api_access_allowed | SIEM Only | [YARA-L](google-secops-yaral/containers-kubernetes/k8s_anonymous_api_access_allowed.yaral) | â€” | â€” |
| containers-kubernetes | k8s_cluster_admin_rolebinding_created | SIEM Only | [YARA-L](google-secops-yaral/containers-kubernetes/k8s_cluster_admin_rolebinding_created.yaral) | â€” | â€” |
| containers-kubernetes | k8s_container_escape_nsenter_or_mount | SIEM + EDR | [YARA-L](google-secops-yaral/containers-kubernetes/k8s_container_escape_nsenter_or_mount.yaral) | [CQL](crowdstrike-cql/containers-kubernetes/k8s_container_escape_nsenter_or_mount.cql) | [S1](sentinelone-dv/containers-kubernetes/k8s_container_escape_nsenter_or_mount.s1ql) |
| containers-kubernetes | k8s_daemonset_created_for_persistence | SIEM Only | [YARA-L](google-secops-yaral/containers-kubernetes/k8s_daemonset_created_for_persistence.yaral) | â€” | â€” |
| containers-kubernetes | k8s_hostpath_mount_root_filesystem | SIEM Only | [YARA-L](google-secops-yaral/containers-kubernetes/k8s_hostpath_mount_root_filesystem.yaral) | â€” | â€” |
| containers-kubernetes | k8s_pod_exec_interactive_shell | SIEM Only | [YARA-L](google-secops-yaral/containers-kubernetes/k8s_pod_exec_interactive_shell.yaral) | â€” | â€” |
| containers-kubernetes | k8s_privileged_pod_created | SIEM Only | [YARA-L](google-secops-yaral/containers-kubernetes/k8s_privileged_pod_created.yaral) | â€” | â€” |
| containers-kubernetes | k8s_secrets_list_or_get_burst | SIEM Only | [YARA-L](google-secops-yaral/containers-kubernetes/k8s_secrets_list_or_get_burst.yaral) | â€” | â€” |
| containers-kubernetes | k8s_service_token_read_command | SIEM + EDR | [YARA-L](google-secops-yaral/containers-kubernetes/k8s_service_token_read_command.yaral) | [CQL](crowdstrike-cql/containers-kubernetes/k8s_service_token_read_command.cql) | [S1](sentinelone-dv/containers-kubernetes/k8s_service_token_read_command.s1ql) |
| containers-kubernetes | k8s_untrusted_public_image_deployed | SIEM Only | [YARA-L](google-secops-yaral/containers-kubernetes/k8s_untrusted_public_image_deployed.yaral) | â€” | â€” |
| containers-kubernetes | review_mounted_token_upload | SIEM + EDR | [YARA-L](google-secops-yaral/containers-kubernetes/review_mounted_token_upload.yaral) | [CQL](crowdstrike-cql/containers-kubernetes/review_mounted_token_upload.cql) | [S1](sentinelone-dv/containers-kubernetes/review_mounted_token_upload.s1ql) |
| containers-kubernetes | signal_privileged_restart_container | SIEM + EDR | [YARA-L](google-secops-yaral/containers-kubernetes/signal_privileged_restart_container.yaral) | [CQL](crowdstrike-cql/containers-kubernetes/signal_privileged_restart_container.cql) | [S1](sentinelone-dv/containers-kubernetes/signal_privileged_restart_container.s1ql) |
| database-dlp-storage | audit_external_sftp_delivery | SIEM Only | [YARA-L](google-secops-yaral/database-dlp-storage/audit_external_sftp_delivery.yaral) | — | — |
| database-dlp-storage | ckc_sql_export | SIEM Only | [YARA-L](google-secops-yaral/database-dlp-storage/ckc_sql_export.yaral) | — | — |
| database-dlp-storage | ckc_storage_dlp | SIEM Only | [YARA-L](google-secops-yaral/database-dlp-storage/ckc_storage_dlp.yaral) | — | — |
| database-dlp-storage | db_audit_logging_disabled_or_altered | SIEM Only | [YARA-L](google-secops-yaral/database-dlp-storage/db_audit_logging_disabled_or_altered.yaral) | â€” | â€” |
| database-dlp-storage | db_bulk_table_export_or_dump | SIEM + EDR | [YARA-L](google-secops-yaral/database-dlp-storage/db_bulk_table_export_or_dump.yaral) | [CQL](crowdstrike-cql/database-dlp-storage/db_bulk_table_export_or_dump.cql) | [S1](sentinelone-dv/database-dlp-storage/db_bulk_table_export_or_dump.s1ql) |
| database-dlp-storage | db_clr_assembly_or_udf_loaded | SIEM Only | [YARA-L](google-secops-yaral/database-dlp-storage/db_clr_assembly_or_udf_loaded.yaral) | â€” | â€” |
| database-dlp-storage | db_mssql_xp_cmdshell_enabled_or_exec | SIEM Only | [YARA-L](google-secops-yaral/database-dlp-storage/db_mssql_xp_cmdshell_enabled_or_exec.yaral) | â€” | â€” |
| database-dlp-storage | db_new_sysadmin_or_superuser_created | SIEM Only | [YARA-L](google-secops-yaral/database-dlp-storage/db_new_sysadmin_or_superuser_created.yaral) | â€” | â€” |
| database-dlp-storage | db_sql_server_shell_child | SIEM + EDR | [YARA-L](google-secops-yaral/database-dlp-storage/db_sql_server_shell_child.yaral) | [CQL](crowdstrike-cql/database-dlp-storage/db_sql_server_shell_child.cql) | [S1](sentinelone-dv/database-dlp-storage/db_sql_server_shell_child.s1ql) |
| database-dlp-storage | db_unusual_external_ip_db_port_connection | SIEM Only | [YARA-L](google-secops-yaral/database-dlp-storage/db_unusual_external_ip_db_port_connection.yaral) | â€” | â€” |
| database-dlp-storage | dlp_mass_file_download_from_sharepoint_gdrive | SIEM Only | [YARA-L](google-secops-yaral/database-dlp-storage/dlp_mass_file_download_from_sharepoint_gdrive.yaral) | â€” | â€” |
| database-dlp-storage | dlp_sensitive_data_upload_to_personal_cloud | SIEM Only | [YARA-L](google-secops-yaral/database-dlp-storage/dlp_sensitive_data_upload_to_personal_cloud.yaral) | â€” | â€” |
| database-dlp-storage | p1_sensitive_paste_delivery | SIEM Only | [YARA-L](google-secops-yaral/database-dlp-storage/p1_sensitive_paste_delivery.yaral) | — | — |
| database-dlp-storage | priority_sensitive_plaintext_ftp | SIEM Only | [YARA-L](google-secops-yaral/database-dlp-storage/priority_sensitive_plaintext_ftp.yaral) | — | — |
| database-dlp-storage | review_symmetric_external_delivery | SIEM Only | [YARA-L](google-secops-yaral/database-dlp-storage/review_symmetric_external_delivery.yaral) | — | — |
| database-dlp-storage | signal_bluetooth_sensitive_transfer | SIEM Only | [YARA-L](google-secops-yaral/database-dlp-storage/signal_bluetooth_sensitive_transfer.yaral) | — | — |
| database-dlp-storage | signal_uniform_sensitive_uploads | SIEM Only | [YARA-L](google-secops-yaral/database-dlp-storage/signal_uniform_sensitive_uploads.yaral) | — | — |
| database-dlp-storage | storage_mass_writes_secondary_drive | SIEM + EDR | [YARA-L](google-secops-yaral/database-dlp-storage/storage_mass_writes_secondary_drive.yaral) | [CQL](crowdstrike-cql/database-dlp-storage/storage_mass_writes_secondary_drive.cql) | [S1](sentinelone-dv/database-dlp-storage/storage_mass_writes_secondary_drive.s1ql) |
| database-dlp-storage | storage_ransomware_mass_file_rename_extension | SIEM + EDR | [YARA-L](google-secops-yaral/database-dlp-storage/storage_ransomware_mass_file_rename_extension.yaral) | [CQL](crowdstrike-cql/database-dlp-storage/storage_ransomware_mass_file_rename_extension.cql) | [S1](sentinelone-dv/database-dlp-storage/storage_ransomware_mass_file_rename_extension.s1ql) |
| database-dlp-storage | v20_external_repo_upload | SIEM Only | [YARA-L](google-secops-yaral/database-dlp-storage/v20_external_repo_upload.yaral) | — | — |
| database-dlp-storage | watch_hourly_sensitive_transfer | SIEM Only | [YARA-L](google-secops-yaral/database-dlp-storage/watch_hourly_sensitive_transfer.yaral) | — | — |
| dns | ckc_dns_txt_fanout | SIEM Only | [YARA-L](google-secops-yaral/dns/ckc_dns_txt_fanout.yaral) | — | — |
| dns | dns_ad_srv_or_ldap_recon_burst | SIEM Only | [YARA-L](google-secops-yaral/dns/dns_ad_srv_or_ldap_recon_burst.yaral) | â€” | â€” |
| dns | dns_direct_outbound_port_53_bypass | SIEM Only | [YARA-L](google-secops-yaral/dns/dns_direct_outbound_port_53_bypass.yaral) | â€” | â€” |
| dns | dns_dynamic_dns_provider_query | SIEM Only | [YARA-L](google-secops-yaral/dns/dns_dynamic_dns_provider_query.yaral) | â€” | â€” |
| dns | dns_external_doh_resolver_bypass | SIEM Only | [YARA-L](google-secops-yaral/dns/dns_external_doh_resolver_bypass.yaral) | â€” | â€” |
| dns | dns_ip_lookup_service_recon | SIEM Only | [YARA-L](google-secops-yaral/dns/dns_ip_lookup_service_recon.yaral) | â€” | â€” |
| dns | dns_null_or_mx_record_tunnel_anomaly | SIEM Only | [YARA-L](google-secops-yaral/dns/dns_null_or_mx_record_tunnel_anomaly.yaral) | â€” | â€” |
| dns | dns_nxdomain_burst_dga_indicator | SIEM Only | [YARA-L](google-secops-yaral/dns/dns_nxdomain_burst_dga_indicator.yaral) | â€” | â€” |
| dns | dns_punycode_xn_domain_phishing | SIEM Only | [YARA-L](google-secops-yaral/dns/dns_punycode_xn_domain_phishing.yaral) | â€” | â€” |
| dns | dns_tunneling_long_subdomain_burst | SIEM Only | [YARA-L](google-secops-yaral/dns/dns_tunneling_long_subdomain_burst.yaral) | â€” | â€” |
| dns | dns_txt_record_query_spike | SIEM Only | [YARA-L](google-secops-yaral/dns/dns_txt_record_query_spike.yaral) | â€” | â€” |
| email-security | ckc_delivered_archive_lure | SIEM Only | [YARA-L](google-secops-yaral/email-security/ckc_delivered_archive_lure.yaral) | — | — |
| email-security | ckc_delivered_credential_link | SIEM Only | [YARA-L](google-secops-yaral/email-security/ckc_delivered_credential_link.yaral) | — | — |
| email-security | ckc_external_forward | SIEM Only | [YARA-L](google-secops-yaral/email-security/ckc_external_forward.yaral) | — | — |
| email-security | ckc_mail_delegate | SIEM Only | [YARA-L](google-secops-yaral/email-security/ckc_mail_delegate.yaral) | — | — |
| email-security | ckc_sharepoint_download | SIEM Only | [YARA-L](google-secops-yaral/email-security/ckc_sharepoint_download.yaral) | — | — |
| email-security | email_dmarc_spf_dkim_spoofing_delivered | SIEM Only | [YARA-L](google-secops-yaral/email-security/email_dmarc_spf_dkim_spoofing_delivered.yaral) | â€” | â€” |
| email-security | email_gateway_attachment_macro_or_iso_delivered | SIEM Only | [YARA-L](google-secops-yaral/email-security/email_gateway_attachment_macro_or_iso_delivered.yaral) | â€” | â€” |
| email-security | email_mailbox_access_or_send_burst | SIEM Only | [YARA-L](google-secops-yaral/email-security/email_mailbox_access_or_send_burst.yaral) | â€” | â€” |
| email-security | email_mailbox_auditing_disabled | SIEM Only | [YARA-L](google-secops-yaral/email-security/email_mailbox_auditing_disabled.yaral) | â€” | â€” |
| email-security | email_mailbox_delegation_granted | SIEM Only | [YARA-L](google-secops-yaral/email-security/email_mailbox_delegation_granted.yaral) | â€” | â€” |
| email-security | email_mass_internal_phishing_send_spike | SIEM Only | [YARA-L](google-secops-yaral/email-security/email_mass_internal_phishing_send_spike.yaral) | â€” | â€” |
| email-security | email_oauth_mail_read_app_authorized | SIEM Only | [YARA-L](google-secops-yaral/email-security/email_oauth_mail_read_app_authorized.yaral) | â€” | â€” |
| email-security | email_outlook_spawning_script_interpreter | SIEM + EDR | [YARA-L](google-secops-yaral/email-security/email_outlook_spawning_script_interpreter.yaral) | [CQL](crowdstrike-cql/email-security/email_outlook_spawning_script_interpreter.cql) | [S1](sentinelone-dv/email-security/email_outlook_spawning_script_interpreter.s1ql) |
| email-security | email_quarantine_release_by_compromised_user | SIEM Only | [YARA-L](google-secops-yaral/email-security/email_quarantine_release_by_compromised_user.yaral) | â€” | â€” |
| email-security | email_suspicious_inbox_forwarding_or_hide_rule | SIEM Only | [YARA-L](google-secops-yaral/email-security/email_suspicious_inbox_forwarding_or_hide_rule.yaral) | â€” | â€” |
| email-security | email_transport_rule_bypass_spam_filter | SIEM Only | [YARA-L](google-secops-yaral/email-security/email_transport_rule_bypass_spam_filter.yaral) | â€” | â€” |
| email-security | gap_inbound_mail_flood | SIEM Only | [YARA-L](google-secops-yaral/email-security/gap_inbound_mail_flood.yaral) | — | — |
| email-security | outlook_outbound_smb_external_webdav_ntlm_leak | SIEM + EDR | [YARA-L](google-secops-yaral/email-security/outlook_outbound_smb_external_webdav_ntlm_leak.yaral) | [CQL](crowdstrike-cql/email-security/outlook_outbound_smb_external_webdav_ntlm_leak.cql) | [S1](sentinelone-dv/email-security/outlook_outbound_smb_external_webdav_ntlm_leak.s1ql) |
| email-security | review_outlook_executable_rule | SIEM Only | [YARA-L](google-secops-yaral/email-security/review_outlook_executable_rule.yaral) | — | — |
| email-security | review_scripted_outlook_form | SIEM Only | [YARA-L](google-secops-yaral/email-security/review_scripted_outlook_form.yaral) | — | — |
| email-security | signal_exchange_transport_install | SIEM Only | [YARA-L](google-secops-yaral/email-security/signal_exchange_transport_install.yaral) | — | — |
| email-security | v20_exchange_multi_mailbox | SIEM Only | [YARA-L](google-secops-yaral/email-security/v20_exchange_multi_mailbox.yaral) | — | — |
| endpoint-alerts | apple_ios_ipados_sqli_mdm_compromise_egress | SIEM Only | [YARA-L](google-secops-yaral/endpoint-alerts/apple_ios_ipados_sqli_mdm_compromise_egress.yaral) | — | — |
| endpoint-alerts | ckc_exploit_prevention | SIEM Only | [YARA-L](google-secops-yaral/endpoint-alerts/ckc_exploit_prevention.yaral) | — | — |
| endpoint-alerts | defender_backdoor_verdict | SIEM Only | [YARA-L](google-secops-yaral/endpoint-alerts/defender_backdoor_verdict.yaral) | â€” | â€” |
| endpoint-alerts | defender_bootkit_verdict | SIEM Only | [YARA-L](google-secops-yaral/endpoint-alerts/defender_bootkit_verdict.yaral) | â€” | â€” |
| endpoint-alerts | defender_coinminer_verdict | SIEM Only | [YARA-L](google-secops-yaral/endpoint-alerts/defender_coinminer_verdict.yaral) | â€” | â€” |
| endpoint-alerts | defender_credential_theft_verdict | SIEM Only | [YARA-L](google-secops-yaral/endpoint-alerts/defender_credential_theft_verdict.yaral) | â€” | â€” |
| endpoint-alerts | defender_exploit_verdict | SIEM Only | [YARA-L](google-secops-yaral/endpoint-alerts/defender_exploit_verdict.yaral) | â€” | â€” |
| endpoint-alerts | defender_ransomware_verdict | SIEM Only | [YARA-L](google-secops-yaral/endpoint-alerts/defender_ransomware_verdict.yaral) | â€” | â€” |
| endpoint-alerts | defender_remote_access_trojan | SIEM Only | [YARA-L](google-secops-yaral/endpoint-alerts/defender_remote_access_trojan.yaral) | â€” | â€” |
| endpoint-alerts | defender_rootkit_verdict | SIEM Only | [YARA-L](google-secops-yaral/endpoint-alerts/defender_rootkit_verdict.yaral) | â€” | â€” |
| endpoint-alerts | defender_webshell_verdict | SIEM Only | [YARA-L](google-secops-yaral/endpoint-alerts/defender_webshell_verdict.yaral) | â€” | â€” |
| endpoint-alerts | defender_wiper_verdict | SIEM Only | [YARA-L](google-secops-yaral/endpoint-alerts/defender_wiper_verdict.yaral) | â€” | â€” |
| endpoint-alerts | detect_replaced_image_control_channel | SIEM Only | [YARA-L](google-secops-yaral/endpoint-alerts/detect_replaced_image_control_channel.yaral) | — | — |
| endpoint-alerts | review_browser_thread_session | SIEM Only | [YARA-L](google-secops-yaral/endpoint-alerts/review_browser_thread_session.yaral) | — | — |
| endpoint-alerts | review_creator_parent_disagreement | SIEM Only | [YARA-L](google-secops-yaral/endpoint-alerts/review_creator_parent_disagreement.yaral) | — | — |
| endpoint-alerts | review_defender_ui_conflict | SIEM Only | [YARA-L](google-secops-yaral/endpoint-alerts/review_defender_ui_conflict.yaral) | — | — |
| endpoint-alerts | review_privileged_installer_replacement | SIEM Only | [YARA-L](google-secops-yaral/endpoint-alerts/review_privileged_installer_replacement.yaral) | — | — |
| endpoint-alerts | review_privileged_service_replacement | SIEM Only | [YARA-L](google-secops-yaral/endpoint-alerts/review_privileged_service_replacement.yaral) | — | — |
| endpoint-alerts | review_protected_ptrace_write | SIEM Only | [YARA-L](google-secops-yaral/endpoint-alerts/review_protected_ptrace_write.yaral) | — | — |
| endpoint-alerts | review_ssh_cross_user_channel | SIEM Only | [YARA-L](google-secops-yaral/endpoint-alerts/review_ssh_cross_user_channel.yaral) | — | — |
| endpoint-alerts | review_unexpected_dylib_resolution | SIEM Only | [YARA-L](google-secops-yaral/endpoint-alerts/review_unexpected_dylib_resolution.yaral) | — | — |
| endpoint-alerts | review_unexpected_net_resolution | SIEM Only | [YARA-L](google-secops-yaral/endpoint-alerts/review_unexpected_net_resolution.yaral) | — | — |
| endpoint-alerts | review_unexpected_version_library | SIEM Only | [YARA-L](google-secops-yaral/endpoint-alerts/review_unexpected_version_library.yaral) | — | — |
| endpoint-alerts | review_vdso_write_integrity | SIEM Only | [YARA-L](google-secops-yaral/endpoint-alerts/review_vdso_write_integrity.yaral) | — | — |
| identity-saas | audit_chat_secret_reads | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/audit_chat_secret_reads.yaral) | — | — |
| identity-saas | ckc_disable_conditional_access | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/ckc_disable_conditional_access.yaral) | — | — |
| identity-saas | ckc_idp_spray | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/ckc_idp_spray.yaral) | — | — |
| identity-saas | ckc_privileged_group_add | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/ckc_privileged_group_add.yaral) | — | — |
| identity-saas | ckc_rc4_service_sweep | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/ckc_rc4_service_sweep.yaral) | — | — |
| identity-saas | ckc_remote_admin_share | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/ckc_remote_admin_share.yaral) | — | — |
| identity-saas | ckc_replication_rights | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/ckc_replication_rights.yaral) | — | — |
| identity-saas | ckc_role_assignment | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/ckc_role_assignment.yaral) | — | — |
| identity-saas | cookie_session_device_conflict | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/cookie_session_device_conflict.yaral) | — | — |
| identity-saas | detect_unexpected_saml_signer | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/detect_unexpected_saml_signer.yaral) | — | — |
| identity-saas | gap_domain_account_burst | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/gap_domain_account_burst.yaral) | — | — |
| identity-saas | idp_ad_dcsync_replication_request | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/idp_ad_dcsync_replication_request.yaral) | â€” | â€” |
| identity-saas | idp_ad_domain_admin_group_addition | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/idp_ad_domain_admin_group_addition.yaral) | â€” | â€” |
| identity-saas | idp_ad_kerberoasting_rc4_tgs_burst | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/idp_ad_kerberoasting_rc4_tgs_burst.yaral) | â€” | â€” |
| identity-saas | idp_brute_force_single_account_lockout | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/idp_brute_force_single_account_lockout.yaral) | â€” | â€” |
| identity-saas | idp_conditional_access_policy_modified | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/idp_conditional_access_policy_modified.yaral) | â€” | â€” |
| identity-saas | idp_mfa_method_removed_or_disabled | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/idp_mfa_method_removed_or_disabled.yaral) | â€” | â€” |
| identity-saas | idp_multi_country_login | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/idp_multi_country_login.yaral) | â€” | â€” |
| identity-saas | idp_new_federation_or_sso_provider_added | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/idp_new_federation_or_sso_provider_added.yaral) | â€” | â€” |
| identity-saas | idp_password_spray_followed_by_success | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/idp_password_spray_followed_by_success.yaral) | â€” | â€” |
| identity-saas | idp_privileged_role_or_oauth_app_consent | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/idp_privileged_role_or_oauth_app_consent.yaral) | â€” | â€” |
| identity-saas | mdi_golden_ticket_anomaly | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/mdi_golden_ticket_anomaly.yaral) | — | — |
| identity-saas | p1_decoy_domain_logon | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/p1_decoy_domain_logon.yaral) | — | — |
| identity-saas | p1_hash_reuse_logon | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/p1_hash_reuse_logon.yaral) | — | — |
| identity-saas | p1_protected_device_registration | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/p1_protected_device_registration.yaral) | — | — |
| identity-saas | p1_sid_history_added | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/p1_sid_history_added.yaral) | — | — |
| identity-saas | p1_ticket_reuse_logon | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/p1_ticket_reuse_logon.yaral) | — | — |
| identity-saas | ping_identity_pingam_disallowed_inputs | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/ping_identity_pingam_disallowed_inputs.yaral) | â€” | â€” |
| identity-saas | priority_directory_replica_creation | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/priority_directory_replica_creation.yaral) | — | — |
| identity-saas | priority_local_admin_remote_fanout | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/priority_local_admin_remote_fanout.yaral) | — | — |
| identity-saas | priority_reversible_password_enabled | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/priority_reversible_password_enabled.yaral) | — | — |
| identity-saas | priority_unapproved_pim_activation | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/priority_unapproved_pim_activation.yaral) | — | — |
| identity-saas | review_compromised_account_asp | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/review_compromised_account_asp.yaral) | — | — |
| identity-saas | review_cookie_subject_conflict | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/review_cookie_subject_conflict.yaral) | — | — |
| identity-saas | review_entra_aitm_otp | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/review_entra_aitm_otp.yaral) | — | — |
| identity-saas | review_mdi_dc_skeleton_key | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/review_mdi_dc_skeleton_key.yaral) | — | — |
| identity-saas | review_mdi_sensitive_ap_req | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/review_mdi_sensitive_ap_req.yaral) | — | — |
| identity-saas | servicenow_unsafe_reflection_script_or_role_change | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/servicenow_unsafe_reflection_script_or_role_change.yaral) | — | — |
| identity-saas | signal_delegated_partner_role | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/signal_delegated_partner_role.yaral) | — | — |
| identity-saas | signal_domain_federation_change | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/signal_domain_federation_change.yaral) | — | — |
| identity-saas | signal_external_logon_script | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/signal_external_logon_script.yaral) | — | — |
| identity-saas | signal_hybrid_cloud_role_change | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/signal_hybrid_cloud_role_change.yaral) | — | — |
| identity-saas | suspicious_voice_call_then_quick_assist | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/suspicious_voice_call_then_quick_assist.yaral) | — | — |
| identity-saas | v20_asrep_no_preauth | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/v20_asrep_no_preauth.yaral) | — | — |
| identity-saas | v20_gpo_extension_change | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/v20_gpo_extension_change.yaral) | — | — |
| identity-saas | v20_mfa_push_denials | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/v20_mfa_push_denials.yaral) | — | — |
| identity-saas | v20_rdp_success_fanout | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/v20_rdp_success_fanout.yaral) | — | — |
| identity-saas | vishing_oauth_aitm_token_theft | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/vishing_oauth_aitm_token_theft.yaral) | â€” | â€” |
| identity-saas | watch_access_token_device_conflict | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/watch_access_token_device_conflict.yaral) | — | — |
| identity-saas | watch_certificate_identity_conflict | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/watch_certificate_identity_conflict.yaral) | — | — |
| linux-macos | acronis_cpanel_whm_cmd_injection_shell | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/acronis_cpanel_whm_cmd_injection_shell.yaral) | [CQL](crowdstrike-cql/linux-macos/acronis_cpanel_whm_cmd_injection_shell.cql) | [S1](sentinelone-dv/linux-macos/acronis_cpanel_whm_cmd_injection_shell.s1ql) |
| linux-macos | audit_shell_exit_trap | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/audit_shell_exit_trap.yaral) | [CQL](crowdstrike-cql/linux-macos/audit_shell_exit_trap.cql) | [S1](sentinelone-dv/linux-macos/audit_shell_exit_trap.s1ql) |
| linux-macos | audit_temporary_dylib_insert | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/audit_temporary_dylib_insert.yaral) | [CQL](crowdstrike-cql/linux-macos/audit_temporary_dylib_insert.cql) | [S1](sentinelone-dv/linux-macos/audit_temporary_dylib_insert.s1ql) |
| linux-macos | cicd_package_manager_spawning_shell_or_exfil | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/cicd_package_manager_spawning_shell_or_exfil.yaral) | [CQL](crowdstrike-cql/linux-macos/cicd_package_manager_spawning_shell_or_exfil.cql) | [S1](sentinelone-dv/linux-macos/cicd_package_manager_spawning_shell_or_exfil.s1ql) |
| linux-macos | ckc_apple_script_shell | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/ckc_apple_script_shell.yaral) | [CQL](crowdstrike-cql/linux-macos/ckc_apple_script_shell.cql) | [S1](sentinelone-dv/linux-macos/ckc_apple_script_shell.s1ql) |
| linux-macos | ckc_history_clear | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/ckc_history_clear.yaral) | [CQL](crowdstrike-cql/linux-macos/ckc_history_clear.cql) | [S1](sentinelone-dv/linux-macos/ckc_history_clear.s1ql) |
| linux-macos | ckc_launch_agent | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/ckc_launch_agent.yaral) | [CQL](crowdstrike-cql/linux-macos/ckc_launch_agent.cql) | [S1](sentinelone-dv/linux-macos/ckc_launch_agent.s1ql) |
| linux-macos | ckc_ssh_key_append | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/ckc_ssh_key_append.yaral) | [CQL](crowdstrike-cql/linux-macos/ckc_ssh_key_append.cql) | [S1](sentinelone-dv/linux-macos/ckc_ssh_key_append.s1ql) |
| linux-macos | ckc_ssh_reverse | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/ckc_ssh_reverse.yaral) | [CQL](crowdstrike-cql/linux-macos/ckc_ssh_reverse.cql) | [S1](sentinelone-dv/linux-macos/ckc_ssh_reverse.s1ql) |
| linux-macos | ckc_systemd_link_tmp | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/ckc_systemd_link_tmp.yaral) | [CQL](crowdstrike-cql/linux-macos/ckc_systemd_link_tmp.cql) | [S1](sentinelone-dv/linux-macos/ckc_systemd_link_tmp.s1ql) |
| linux-macos | ckc_web_shell_fetch | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/ckc_web_shell_fetch.yaral) | [CQL](crowdstrike-cql/linux-macos/ckc_web_shell_fetch.cql) | [S1](sentinelone-dv/linux-macos/ckc_web_shell_fetch.s1ql) |
| linux-macos | detect_proc_memory_write | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/detect_proc_memory_write.yaral) | [CQL](crowdstrike-cql/linux-macos/detect_proc_memory_write.cql) | [S1](sentinelone-dv/linux-macos/detect_proc_memory_write.s1ql) |
| linux-macos | detect_scripted_terminal_input | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/detect_scripted_terminal_input.yaral) | [CQL](crowdstrike-cql/linux-macos/detect_scripted_terminal_input.cql) | [S1](sentinelone-dv/linux-macos/detect_scripted_terminal_input.s1ql) |
| linux-macos | detect_temporary_app_signing | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/detect_temporary_app_signing.yaral) | [CQL](crowdstrike-cql/linux-macos/detect_temporary_app_signing.cql) | [S1](sentinelone-dv/linux-macos/detect_temporary_app_signing.s1ql) |
| linux-macos | detect_untrusted_installer_package | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/detect_untrusted_installer_package.yaral) | [CQL](crowdstrike-cql/linux-macos/detect_untrusted_installer_package.cql) | [S1](sentinelone-dv/linux-macos/detect_untrusted_installer_package.s1ql) |
| linux-macos | gap_bashrc_fetch_append | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/gap_bashrc_fetch_append.yaral) | [CQL](crowdstrike-cql/linux-macos/gap_bashrc_fetch_append.cql) | [S1](sentinelone-dv/linux-macos/gap_bashrc_fetch_append.s1ql) |
| linux-macos | gap_history_password_search | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/gap_history_password_search.yaral) | [CQL](crowdstrike-cql/linux-macos/gap_history_password_search.cql) | [S1](sentinelone-dv/linux-macos/gap_history_password_search.s1ql) |
| linux-macos | gap_mac_quarantine_removal | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/gap_mac_quarantine_removal.yaral) | [CQL](crowdstrike-cql/linux-macos/gap_mac_quarantine_removal.cql) | [S1](sentinelone-dv/linux-macos/gap_mac_quarantine_removal.s1ql) |
| linux-macos | gap_shell_null_history | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/gap_shell_null_history.yaral) | [CQL](crowdstrike-cql/linux-macos/gap_shell_null_history.cql) | [S1](sentinelone-dv/linux-macos/gap_shell_null_history.s1ql) |
| linux-macos | gap_truncate_auth_log | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/gap_truncate_auth_log.yaral) | [CQL](crowdstrike-cql/linux-macos/gap_truncate_auth_log.cql) | [S1](sentinelone-dv/linux-macos/gap_truncate_auth_log.s1ql) |
| linux-macos | linux_auditd_or_history_log_tamper | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/linux_auditd_or_history_log_tamper.yaral) | [CQL](crowdstrike-cql/linux-macos/linux_auditd_or_history_log_tamper.cql) | [S1](sentinelone-dv/linux-macos/linux_auditd_or_history_log_tamper.s1ql) |
| linux-macos | linux_bpf_reuseport_lpe_root_shell | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/linux_bpf_reuseport_lpe_root_shell.yaral) | [CQL](crowdstrike-cql/linux-macos/linux_bpf_reuseport_lpe_root_shell.cql) | [S1](sentinelone-dv/linux-macos/linux_bpf_reuseport_lpe_root_shell.s1ql) |
| linux-macos | linux_cron_persistence_modification | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/linux_cron_persistence_modification.yaral) | [CQL](crowdstrike-cql/linux-macos/linux_cron_persistence_modification.cql) | [S1](sentinelone-dv/linux-macos/linux_cron_persistence_modification.s1ql) |
| linux-macos | linux_curl_wget_pipe_to_shell | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/linux_curl_wget_pipe_to_shell.yaral) | [CQL](crowdstrike-cql/linux-macos/linux_curl_wget_pipe_to_shell.cql) | [S1](sentinelone-dv/linux-macos/linux_curl_wget_pipe_to_shell.s1ql) |
| linux-macos | linux_kernel_module_load_insmod | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/linux_kernel_module_load_insmod.yaral) | [CQL](crowdstrike-cql/linux-macos/linux_kernel_module_load_insmod.cql) | [S1](sentinelone-dv/linux-macos/linux_kernel_module_load_insmod.s1ql) |
| linux-macos | linux_ld_preload_hijacking | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/linux_ld_preload_hijacking.yaral) | [CQL](crowdstrike-cql/linux-macos/linux_ld_preload_hijacking.cql) | [S1](sentinelone-dv/linux-macos/linux_ld_preload_hijacking.s1ql) |
| linux-macos | linux_passwd_shadow_credential_access | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/linux_passwd_shadow_credential_access.yaral) | [CQL](crowdstrike-cql/linux-macos/linux_passwd_shadow_credential_access.cql) | [S1](sentinelone-dv/linux-macos/linux_passwd_shadow_credential_access.s1ql) |
| linux-macos | linux_reverse_shell_or_tmp_execution | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/linux_reverse_shell_or_tmp_execution.yaral) | [CQL](crowdstrike-cql/linux-macos/linux_reverse_shell_or_tmp_execution.cql) | [S1](sentinelone-dv/linux-macos/linux_reverse_shell_or_tmp_execution.s1ql) |
| linux-macos | linux_ssh_authorized_keys_tamper | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/linux_ssh_authorized_keys_tamper.yaral) | [CQL](crowdstrike-cql/linux-macos/linux_ssh_authorized_keys_tamper.cql) | [S1](sentinelone-dv/linux-macos/linux_ssh_authorized_keys_tamper.s1ql) |
| linux-macos | linux_sudo_suid_privilege_escalation | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/linux_sudo_suid_privilege_escalation.yaral) | [CQL](crowdstrike-cql/linux-macos/linux_sudo_suid_privilege_escalation.cql) | [S1](sentinelone-dv/linux-macos/linux_sudo_suid_privilege_escalation.s1ql) |
| linux-macos | macos_launchagent_launchdaemon_persistence | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/macos_launchagent_launchdaemon_persistence.yaral) | [CQL](crowdstrike-cql/linux-macos/macos_launchagent_launchdaemon_persistence.cql) | [S1](sentinelone-dv/linux-macos/macos_launchagent_launchdaemon_persistence.s1ql) |
| linux-macos | p1_kerberos_cache_copy | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/p1_kerberos_cache_copy.yaral) | [CQL](crowdstrike-cql/linux-macos/p1_kerberos_cache_copy.cql) | [S1](sentinelone-dv/linux-macos/p1_kerberos_cache_copy.s1ql) |
| linux-macos | p1_mac_login_hook | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/p1_mac_login_hook.yaral) | [CQL](crowdstrike-cql/linux-macos/p1_mac_login_hook.cql) | [S1](sentinelone-dv/linux-macos/p1_mac_login_hook.s1ql) |
| linux-macos | p1_python_site_hook | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/p1_python_site_hook.yaral) | [CQL](crowdstrike-cql/linux-macos/p1_python_site_hook.cql) | [S1](sentinelone-dv/linux-macos/p1_python_site_hook.s1ql) |
| linux-macos | p1_ssh_private_key_stage | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/p1_ssh_private_key_stage.yaral) | [CQL](crowdstrike-cql/linux-macos/p1_ssh_private_key_stage.cql) | [S1](sentinelone-dv/linux-macos/p1_ssh_private_key_stage.s1ql) |
| linux-macos | p1_timer_from_temp | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/p1_timer_from_temp.yaral) | [CQL](crowdstrike-cql/linux-macos/p1_timer_from_temp.cql) | [S1](sentinelone-dv/linux-macos/p1_timer_from_temp.s1ql) |
| linux-macos | priority_at_temp_job | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/priority_at_temp_job.yaral) | [CQL](crowdstrike-cql/linux-macos/priority_at_temp_job.cql) | [S1](sentinelone-dv/linux-macos/priority_at_temp_job.s1ql) |
| linux-macos | priority_pam_stack_replace | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/priority_pam_stack_replace.yaral) | [CQL](crowdstrike-cql/linux-macos/priority_pam_stack_replace.cql) | [S1](sentinelone-dv/linux-macos/priority_pam_stack_replace.s1ql) |
| linux-macos | priority_proc_environment_password | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/priority_proc_environment_password.yaral) | [CQL](crowdstrike-cql/linux-macos/priority_proc_environment_password.cql) | [S1](sentinelone-dv/linux-macos/priority_proc_environment_password.s1ql) |
| linux-macos | priority_raw_disk_to_temp | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/priority_raw_disk_to_temp.yaral) | [CQL](crowdstrike-cql/linux-macos/priority_raw_disk_to_temp.cql) | [S1](sentinelone-dv/linux-macos/priority_raw_disk_to_temp.s1ql) |
| linux-macos | priority_rc_local_replace | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/priority_rc_local_replace.yaral) | [CQL](crowdstrike-cql/linux-macos/priority_rc_local_replace.cql) | [S1](sentinelone-dv/linux-macos/priority_rc_local_replace.s1ql) |
| linux-macos | review_app_dependency_rewrite | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/review_app_dependency_rewrite.yaral) | [CQL](crowdstrike-cql/linux-macos/review_app_dependency_rewrite.cql) | [S1](sentinelone-dv/linux-macos/review_app_dependency_rewrite.s1ql) |
| linux-macos | review_loginwindow_reopen | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/review_loginwindow_reopen.yaral) | [CQL](crowdstrike-cql/linux-macos/review_loginwindow_reopen.cql) | [S1](sentinelone-dv/linux-macos/review_loginwindow_reopen.s1ql) |
| linux-macos | review_python_shm_module | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/review_python_shm_module.yaral) | [CQL](crowdstrike-cql/linux-macos/review_python_shm_module.cql) | [S1](sentinelone-dv/linux-macos/review_python_shm_module.s1ql) |
| linux-macos | review_securityd_debug_core | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/review_securityd_debug_core.yaral) | [CQL](crowdstrike-cql/linux-macos/review_securityd_debug_core.cql) | [S1](sentinelone-dv/linux-macos/review_securityd_debug_core.s1ql) |
| linux-macos | sap_service_shell_child | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/sap_service_shell_child.yaral) | [CQL](crowdstrike-cql/linux-macos/sap_service_shell_child.cql) | [S1](sentinelone-dv/linux-macos/sap_service_shell_child.s1ql) |
| linux-macos | v20_keychain_dump | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/v20_keychain_dump.yaral) | [CQL](crowdstrike-cql/linux-macos/v20_keychain_dump.cql) | [S1](sentinelone-dv/linux-macos/v20_keychain_dump.s1ql) |
| linux-macos | v20_udev_rule_copy | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/v20_udev_rule_copy.yaral) | [CQL](crowdstrike-cql/linux-macos/v20_udev_rule_copy.cql) | [S1](sentinelone-dv/linux-macos/v20_udev_rule_copy.s1ql) |
| linux-macos | v20_xdg_autostart_copy | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/v20_xdg_autostart_copy.yaral) | [CQL](crowdstrike-cql/linux-macos/v20_xdg_autostart_copy.cql) | [S1](sentinelone-dv/linux-macos/v20_xdg_autostart_copy.s1ql) |
| linux-macos | watch_emond_rule_stage | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/watch_emond_rule_stage.yaral) | [CQL](crowdstrike-cql/linux-macos/watch_emond_rule_stage.cql) | [S1](sentinelone-dv/linux-macos/watch_emond_rule_stage.s1ql) |
| linux-macos | watch_legacy_startup_copy | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/watch_legacy_startup_copy.yaral) | [CQL](crowdstrike-cql/linux-macos/watch_legacy_startup_copy.cql) | [S1](sentinelone-dv/linux-macos/watch_legacy_startup_copy.s1ql) |
| linux-macos | watch_privacy_database_update | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/watch_privacy_database_update.yaral) | [CQL](crowdstrike-cql/linux-macos/watch_privacy_database_update.cql) | [S1](sentinelone-dv/linux-macos/watch_privacy_database_update.s1ql) |
| linux-macos | watch_privileged_applescript_temp | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/watch_privileged_applescript_temp.yaral) | [CQL](crowdstrike-cql/linux-macos/watch_privileged_applescript_temp.cql) | [S1](sentinelone-dv/linux-macos/watch_privileged_applescript_temp.s1ql) |
| linux-macos | watch_temporary_login_item | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/watch_temporary_login_item.yaral) | [CQL](crowdstrike-cql/linux-macos/watch_temporary_login_item.cql) | [S1](sentinelone-dv/linux-macos/watch_temporary_login_item.s1ql) |
| metrics-aggregations | ad_lateral_movement_fan_out_kerberos_ntlm | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/ad_lateral_movement_fan_out_kerberos_ntlm.yaral) | — | — |
| metrics-aggregations | ai_agent_cross_plane_error_to_escalation | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/ai_agent_cross_plane_error_to_escalation.yaral) | — | — |
| metrics-aggregations | auth_high_failure_to_success_ratio_breakin | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/auth_high_failure_to_success_ratio_breakin.yaral) | — | — |
| metrics-aggregations | c2_low_and_slow_periodic_beaconing_stddev | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/c2_low_and_slow_periodic_beaconing_stddev.yaral) | — | — |
| metrics-aggregations | cloud_compute_cryptomining_instance_burst | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/cloud_compute_cryptomining_instance_burst.yaral) | — | — |
| metrics-aggregations | cloud_cross_region_api_spike_anomaly | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/cloud_cross_region_api_spike_anomaly.yaral) | — | — |
| metrics-aggregations | cloud_iam_discovery_enumeration_burst | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/cloud_iam_discovery_enumeration_burst.yaral) | — | — |
| metrics-aggregations | cloud_privilege_escalation_chain_velocity | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/cloud_privilege_escalation_chain_velocity.yaral) | — | — |
| metrics-aggregations | cloud_secrets_bulk_retrieval_burst | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/cloud_secrets_bulk_retrieval_burst.yaral) | — | — |
| metrics-aggregations | cloud_storage_high_volume_egress_exfil | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/cloud_storage_high_volume_egress_exfil.yaral) | — | — |
| metrics-aggregations | dns_dga_nxdomain_to_total_ratio_anomaly | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/dns_dga_nxdomain_to_total_ratio_anomaly.yaral) | — | — |
| metrics-aggregations | dns_tunneling_long_label_query_volume | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/dns_tunneling_long_label_query_volume.yaral) | — | — |
| metrics-aggregations | email_bec_mass_mailbox_read_send_burst | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/email_bec_mass_mailbox_read_send_burst.yaral) | — | — |
| metrics-aggregations | email_internal_phishing_lateral_fanout | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/email_internal_phishing_lateral_fanout.yaral) | — | — |
| metrics-aggregations | endpoint_infostealer_multi_store_access | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/endpoint_infostealer_multi_store_access.yaral) | — | — |
| metrics-aggregations | endpoint_living_off_the_land_entropy_burst | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/endpoint_living_off_the_land_entropy_burst.yaral) | — | — |
| metrics-aggregations | endpoint_lolbin_execution_burst | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/endpoint_lolbin_execution_burst.yaral) | — | — |
| metrics-aggregations | endpoint_mass_file_directory_spread_ransomware | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/endpoint_mass_file_directory_spread_ransomware.yaral) | — | — |
| metrics-aggregations | endpoint_ransomware_pre_encryption_staging | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/endpoint_ransomware_pre_encryption_staging.yaral) | — | — |
| metrics-aggregations | exfil_asymmetric_outbound_vs_inbound_bytes | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/exfil_asymmetric_outbound_vs_inbound_bytes.yaral) | — | — |
| metrics-aggregations | identity_credential_stuffing_high_failure_volume | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/identity_credential_stuffing_high_failure_volume.yaral) | — | — |
| metrics-aggregations | identity_mfa_fatigue_push_bombing | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/identity_mfa_fatigue_push_bombing.yaral) | — | — |
| metrics-aggregations | identity_multi_country_token_replay_anomaly | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/identity_multi_country_token_replay_anomaly.yaral) | — | — |
| metrics-aggregations | identity_oauth_consent_phishing_multi_user_spike | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/identity_oauth_consent_phishing_multi_user_spike.yaral) | — | — |
| metrics-aggregations | identity_password_spray_distinct_accounts | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/identity_password_spray_distinct_accounts.yaral) | — | — |
| metrics-aggregations | k8s_exec_and_secrets_enum_burst | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/k8s_exec_and_secrets_enum_burst.yaral) | — | — |
| metrics-aggregations | k8s_multi_namespace_lateral_traversal | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/k8s_multi_namespace_lateral_traversal.yaral) | — | — |
| metrics-aggregations | linux_automated_discovery_privesc_burst | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/linux_automated_discovery_privesc_burst.yaral) | — | — |
| metrics-aggregations | metrics_proxy_high_volume_http_post_exfil | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/metrics_proxy_high_volume_http_post_exfil.yaral) | — | — |
| metrics-aggregations | network_internal_lateral_port_host_scan | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/network_internal_lateral_port_host_scan.yaral) | — | — |
| metrics-aggregations | network_outbound_bytes_exfiltration_volume | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/network_outbound_bytes_exfiltration_volume.yaral) | — | — |
| metrics-aggregations | ot_ics_multi_plc_unscheduled_write_fanout | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/ot_ics_multi_plc_unscheduled_write_fanout.yaral) | — | — |
| metrics-aggregations | proxy_newly_observed_domain_burst_per_host | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/proxy_newly_observed_domain_burst_per_host.yaral) | — | — |
| metrics-aggregations | saas_oauth_cross_app_token_abuse_fanout | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/saas_oauth_cross_app_token_abuse_fanout.yaral) | — | — |
| metrics-aggregations | saas_sharepoint_gdrive_mass_download | SIEM Only | [YARA-L](google-secops-yaral/metrics-aggregations/saas_sharepoint_gdrive_mass_download.yaral) | — | — |
| network-firewall | audit_unmanaged_remote_console | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/audit_unmanaged_remote_console.yaral) | — | — |
| network-firewall | c2_flow_large_egress | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/c2_flow_large_egress.yaral) | — | — |
| network-firewall | ckc_blocked_ip_sweep | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/ckc_blocked_ip_sweep.yaral) | — | — |
| network-firewall | ckc_east_west_scan | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/ckc_east_west_scan.yaral) | — | — |
| network-firewall | ckc_edge_filter_removal | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/ckc_edge_filter_removal.yaral) | — | — |
| network-firewall | ckc_protocol_tunnel | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/ckc_protocol_tunnel.yaral) | — | — |
| network-firewall | firewall_internal_lateral_scan_smb_rdp_winrm | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/firewall_internal_lateral_scan_smb_rdp_winrm.yaral) | â€” | â€” |
| network-firewall | fw_icmp_tunneling_high_byte_volume | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/fw_icmp_tunneling_high_byte_volume.yaral) | â€” | â€” |
| network-firewall | fw_inbound_rdp_smb_exposed_internet | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/fw_inbound_rdp_smb_exposed_internet.yaral) | â€” | â€” |
| network-firewall | fw_large_outbound_data_transfer_exfil | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/fw_large_outbound_data_transfer_exfil.yaral) | â€” | â€” |
| network-firewall | fw_outbound_irc_or_telnet_legacy_c2 | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/fw_outbound_irc_or_telnet_legacy_c2.yaral) | â€” | â€” |
| network-firewall | fw_outbound_nonstandard_port_c2 | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/fw_outbound_nonstandard_port_c2.yaral) | â€” | â€” |
| network-firewall | fw_outbound_ssh_scp_from_workstation | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/fw_outbound_ssh_scp_from_workstation.yaral) | â€” | â€” |
| network-firewall | fw_outbound_tor_or_anonymizer_port | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/fw_outbound_tor_or_anonymizer_port.yaral) | â€” | â€” |
| network-firewall | fw_policy_or_rule_deleted_disabled | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/fw_policy_or_rule_deleted_disabled.yaral) | â€” | â€” |
| network-firewall | fw_repeated_outbound_destination | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/fw_repeated_outbound_destination.yaral) | â€” | â€” |
| network-firewall | internal_iis_exploit_then_shell | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/internal_iis_exploit_then_shell.yaral) | — | — |
| network-firewall | signal_factory_admin_session | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/signal_factory_admin_session.yaral) | — | — |
| network-firewall | v20_network_config_sweep | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/v20_network_config_sweep.yaral) | — | — |
| network-firewall | watch_device_aaa_fallback | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/watch_device_aaa_fallback.yaral) | — | — |
| secrets-pam | ckc_vault_retrieval | SIEM Only | [YARA-L](google-secops-yaral/secrets-pam/ckc_vault_retrieval.yaral) | — | — |
| secrets-pam | pam_audit_purge | SIEM Only | [YARA-L](google-secops-yaral/secrets-pam/pam_audit_purge.yaral) | â€” | â€” |
| secrets-pam | pam_breakglass_login | SIEM Only | [YARA-L](google-secops-yaral/secrets-pam/pam_breakglass_login.yaral) | â€” | â€” |
| secrets-pam | pam_dual_control_disabled | SIEM Only | [YARA-L](google-secops-yaral/secrets-pam/pam_dual_control_disabled.yaral) | â€” | â€” |
| secrets-pam | pam_emergency_retrieval | SIEM Only | [YARA-L](google-secops-yaral/secrets-pam/pam_emergency_retrieval.yaral) | â€” | â€” |
| secrets-pam | pam_password_rotation_disabled | SIEM Only | [YARA-L](google-secops-yaral/secrets-pam/pam_password_rotation_disabled.yaral) | â€” | â€” |
| secrets-pam | pam_recording_disabled | SIEM Only | [YARA-L](google-secops-yaral/secrets-pam/pam_recording_disabled.yaral) | â€” | â€” |
| secrets-pam | pam_safe_deleted | SIEM Only | [YARA-L](google-secops-yaral/secrets-pam/pam_safe_deleted.yaral) | â€” | â€” |
| secrets-pam | pam_safe_owner_added | SIEM Only | [YARA-L](google-secops-yaral/secrets-pam/pam_safe_owner_added.yaral) | â€” | â€” |
| secrets-pam | pam_vault_admin_added | SIEM Only | [YARA-L](google-secops-yaral/secrets-pam/pam_vault_admin_added.yaral) | â€” | â€” |
| secrets-pam | pam_vault_stopped | SIEM Only | [YARA-L](google-secops-yaral/secrets-pam/pam_vault_stopped.yaral) | â€” | â€” |
| source-control | ckc_repo_archive | SIEM Only | [YARA-L](google-secops-yaral/source-control/ckc_repo_archive.yaral) | — | — |
| source-control | ckc_unsigned_release | SIEM Only | [YARA-L](google-secops-yaral/source-control/ckc_unsigned_release.yaral) | — | — |
| source-control | github_audit_stream_deleted | SIEM Only | [YARA-L](google-secops-yaral/source-control/github_audit_stream_deleted.yaral) | â€” | â€” |
| source-control | github_branch_policy_override | SIEM Only | [YARA-L](google-secops-yaral/source-control/github_branch_policy_override.yaral) | â€” | â€” |
| source-control | github_branch_protection_removed | SIEM Only | [YARA-L](google-secops-yaral/source-control/github_branch_protection_removed.yaral) | â€” | â€” |
| source-control | github_org_deleted | SIEM Only | [YARA-L](google-secops-yaral/source-control/github_org_deleted.yaral) | â€” | â€” |
| source-control | github_org_mfa_requirement_removed | SIEM Only | [YARA-L](google-secops-yaral/source-control/github_org_mfa_requirement_removed.yaral) | â€” | â€” |
| source-control | github_org_saml_disabled | SIEM Only | [YARA-L](google-secops-yaral/source-control/github_org_saml_disabled.yaral) | â€” | â€” |
| source-control | github_push_protection_disabled | SIEM Only | [YARA-L](google-secops-yaral/source-control/github_push_protection_disabled.yaral) | â€” | â€” |
| source-control | github_repository_destroyed | SIEM Only | [YARA-L](google-secops-yaral/source-control/github_repository_destroyed.yaral) | â€” | â€” |
| source-control | github_secret_scanning_disabled | SIEM Only | [YARA-L](google-secops-yaral/source-control/github_secret_scanning_disabled.yaral) | â€” | â€” |
| source-control | github_source_ip_disclosure_disabled | SIEM Only | [YARA-L](google-secops-yaral/source-control/github_source_ip_disclosure_disabled.yaral) | â€” | â€” |
| source-control | priority_unapproved_github_app | SIEM Only | [YARA-L](google-secops-yaral/source-control/priority_unapproved_github_app.yaral) | — | — |
| threat-intel | ckc_lookalike_domain | SIEM Only | [YARA-L](google-secops-yaral/threat-intel/ckc_lookalike_domain.yaral) | — | — |
| threat-intel | ckc_staged_payload | SIEM Only | [YARA-L](google-secops-yaral/threat-intel/ckc_staged_payload.yaral) | — | — |
| threat-intel | ioc_dns_answer | SIEM Only | [YARA-L](google-secops-yaral/threat-intel/ioc_dns_answer.yaral) | â€” | â€” |
| threat-intel | ioc_dns_query | SIEM Only | [YARA-L](google-secops-yaral/threat-intel/ioc_dns_query.yaral) | â€” | â€” |
| threat-intel | ioc_email_attachment | SIEM Only | [YARA-L](google-secops-yaral/threat-intel/ioc_email_attachment.yaral) | â€” | â€” |
| threat-intel | ioc_email_sender | SIEM Only | [YARA-L](google-secops-yaral/threat-intel/ioc_email_sender.yaral) | â€” | â€” |
| threat-intel | ioc_hostile_user_agent | SIEM Only | [YARA-L](google-secops-yaral/threat-intel/ioc_hostile_user_agent.yaral) | â€” | â€” |
| threat-intel | ioc_inbound_allowed | SIEM Only | [YARA-L](google-secops-yaral/threat-intel/ioc_inbound_allowed.yaral) | â€” | â€” |
| threat-intel | ioc_login_success | SIEM Only | [YARA-L](google-secops-yaral/threat-intel/ioc_login_success.yaral) | â€” | â€” |
| threat-intel | ioc_outbound_allowed | SIEM Only | [YARA-L](google-secops-yaral/threat-intel/ioc_outbound_allowed.yaral) | â€” | â€” |
| threat-intel | ioc_proxy_host | SIEM Only | [YARA-L](google-secops-yaral/threat-intel/ioc_proxy_host.yaral) | â€” | â€” |
| threat-intel | ioc_web_url | SIEM Only | [YARA-L](google-secops-yaral/threat-intel/ioc_web_url.yaral) | â€” | â€” |
| virtualization | ckc_mass_vm_shutdown | SIEM Only | [YARA-L](google-secops-yaral/virtualization/ckc_mass_vm_shutdown.yaral) | — | — |
| virtualization | ckc_vcenter_permission | SIEM Only | [YARA-L](google-secops-yaral/virtualization/ckc_vcenter_permission.yaral) | — | — |
| virtualization | vcenter_alarm_removed | SIEM Only | [YARA-L](google-secops-yaral/virtualization/vcenter_alarm_removed.yaral) | â€” | â€” |
| virtualization | vcenter_datastore_removed | SIEM Only | [YARA-L](google-secops-yaral/virtualization/vcenter_datastore_removed.yaral) | â€” | â€” |
| virtualization | vcenter_host_connection_lost | SIEM Only | [YARA-L](google-secops-yaral/virtualization/vcenter_host_connection_lost.yaral) | â€” | â€” |
| virtualization | vcenter_host_disconnected | SIEM Only | [YARA-L](google-secops-yaral/virtualization/vcenter_host_disconnected.yaral) | â€” | â€” |
| virtualization | vcenter_host_removed | SIEM Only | [YARA-L](google-secops-yaral/virtualization/vcenter_host_removed.yaral) | â€” | â€” |
| virtualization | vcenter_license_expired | SIEM Only | [YARA-L](google-secops-yaral/virtualization/vcenter_license_expired.yaral) | â€” | â€” |
| virtualization | vcenter_login_and_admin_change | SIEM Only | [YARA-L](google-secops-yaral/virtualization/vcenter_login_and_admin_change.yaral) | â€” | â€” |
| virtualization | vcenter_permission_removed | SIEM Only | [YARA-L](google-secops-yaral/virtualization/vcenter_permission_removed.yaral) | â€” | â€” |
| virtualization | vcenter_role_removed | SIEM Only | [YARA-L](google-secops-yaral/virtualization/vcenter_role_removed.yaral) | â€” | â€” |
| virtualization | vcenter_vm_removed | SIEM Only | [YARA-L](google-secops-yaral/virtualization/vcenter_vm_removed.yaral) | â€” | â€” |
| virtualization | vcenter_vm_unregistered | SIEM Only | [YARA-L](google-secops-yaral/virtualization/vcenter_vm_unregistered.yaral) | â€” | â€” |
| virtualization | watch_esxi_unapproved_vib | SIEM Only | [YARA-L](google-secops-yaral/virtualization/watch_esxi_unapproved_vib.yaral) | — | — |
| vpn-remote-access | barracuda_esg_cmd_injection | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/barracuda_esg_cmd_injection.yaral) | â€” | â€” |
| vpn-remote-access | cisco_expressway_hardcoded_creds_rce_egress | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/cisco_expressway_hardcoded_creds_rce_egress.yaral) | — | — |
| vpn-remote-access | cisco_fmc_auth_bypass_rce | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/cisco_fmc_auth_bypass_rce.yaral) | â€” | â€” |
| vpn-remote-access | citrix_netscaler_auth_bypass | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/citrix_netscaler_auth_bypass.yaral) | â€” | â€” |
| vpn-remote-access | ckc_plink_reverse | SIEM + EDR | [YARA-L](google-secops-yaral/vpn-remote-access/ckc_plink_reverse.yaral) | [CQL](crowdstrike-cql/vpn-remote-access/ckc_plink_reverse.cql) | [S1](sentinelone-dv/vpn-remote-access/ckc_plink_reverse.s1ql) |
| vpn-remote-access | ckc_vpn_anonymous_login | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/ckc_vpn_anonymous_login.yaral) | — | — |
| vpn-remote-access | f5_bigip_privileged_api_abuse | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/f5_bigip_privileged_api_abuse.yaral) | â€” | â€” |
| vpn-remote-access | fortimanager_fortianalyzer_auth_bypass_rogue_admin | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/fortimanager_fortianalyzer_auth_bypass_rogue_admin.yaral) | — | — |
| vpn-remote-access | fortinet_cw_acd_rce | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/fortinet_cw_acd_rce.yaral) | â€” | â€” |
| vpn-remote-access | ivanti_connect_secure_chain | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/ivanti_connect_secure_chain.yaral) | â€” | â€” |
| vpn-remote-access | mitel_micollab_mivb_exploit | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/mitel_micollab_mivb_exploit.yaral) | â€” | â€” |
| vpn-remote-access | panos_globalprotect_auth_bypass | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/panos_globalprotect_auth_bypass.yaral) | â€” | â€” |
| vpn-remote-access | panos_userid_portal_oob_rce_egress | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/panos_userid_portal_oob_rce_egress.yaral) | — | — |
| vpn-remote-access | priority_vnc_jump_fanout | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/priority_vnc_jump_fanout.yaral) | — | — |
| vpn-remote-access | sonicwall_sma1000_rest_api_auth_bypass | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/sonicwall_sma1000_rest_api_auth_bypass.yaral) | â€” | â€” |
| vpn-remote-access | v20_ssh_success_fanout | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/v20_ssh_success_fanout.yaral) | — | — |
| vpn-remote-access | vpn_admin_config_change_from_external_ip | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/vpn_admin_config_change_from_external_ip.yaral) | â€” | â€” |
| vpn-remote-access | vpn_appliance_crash_followed_by_egress | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/vpn_appliance_crash_followed_by_egress.yaral) | â€” | â€” |
| vpn-remote-access | vpn_brute_force_auth_failures_burst | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/vpn_brute_force_auth_failures_burst.yaral) | â€” | â€” |
| vpn-remote-access | vpn_impossible_travel_concurrent_sessions | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/vpn_impossible_travel_concurrent_sessions.yaral) | â€” | â€” |
| vpn-remote-access | vpn_local_admin_account_created_on_gateway | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/vpn_local_admin_account_created_on_gateway.yaral) | â€” | â€” |
| vpn-remote-access | vpn_login_listed_anonymizer_ip | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/vpn_login_listed_anonymizer_ip.yaral) | â€” | â€” |
| vpn-remote-access | vpn_login_without_correlated_idp_mfa | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/vpn_login_without_correlated_idp_mfa.yaral) | â€” | â€” |
| vpn-remote-access | vpn_rdp_tunneling_chisel_ligolo_plink | SIEM + EDR | [YARA-L](google-secops-yaral/vpn-remote-access/vpn_rdp_tunneling_chisel_ligolo_plink.yaral) | [CQL](crowdstrike-cql/vpn-remote-access/vpn_rdp_tunneling_chisel_ligolo_plink.cql) | [S1](sentinelone-dv/vpn-remote-access/vpn_rdp_tunneling_chisel_ligolo_plink.s1ql) |
| vpn-remote-access | vpn_remote_support_tool_execution | SIEM + EDR | [YARA-L](google-secops-yaral/vpn-remote-access/vpn_remote_support_tool_execution.yaral) | [CQL](crowdstrike-cql/vpn-remote-access/vpn_remote_support_tool_execution.cql) | [S1](sentinelone-dv/vpn-remote-access/vpn_remote_support_tool_execution.s1ql) |
| vpn-remote-access | vpn_ssh_tunnel_or_port_forward_utility | SIEM + EDR | [YARA-L](google-secops-yaral/vpn-remote-access/vpn_ssh_tunnel_or_port_forward_utility.yaral) | [CQL](crowdstrike-cql/vpn-remote-access/vpn_ssh_tunnel_or_port_forward_utility.cql) | [S1](sentinelone-dv/vpn-remote-access/vpn_ssh_tunnel_or_port_forward_utility.s1ql) |
| waf-load-balancer | ckc_allowed_injection | SIEM Only | [YARA-L](google-secops-yaral/waf-load-balancer/ckc_allowed_injection.yaral) | — | — |
| waf-load-balancer | ckc_vulnerability_probe | SIEM Only | [YARA-L](google-secops-yaral/waf-load-balancer/ckc_vulnerability_probe.yaral) | — | — |
| waf-load-balancer | ckc_web_path_sweep | SIEM Only | [YARA-L](google-secops-yaral/waf-load-balancer/ckc_web_path_sweep.yaral) | — | — |
| waf-load-balancer | drupal_core_missing_auth_privileged_change | SIEM Only | [YARA-L](google-secops-yaral/waf-load-balancer/drupal_core_missing_auth_privileged_change.yaral) | — | — |
| waf-load-balancer | priority_compromised_credential_burst | SIEM Only | [YARA-L](google-secops-yaral/waf-load-balancer/priority_compromised_credential_burst.yaral) | — | — |
| waf-load-balancer | waf_admin_endpoint_external_scan | SIEM Only | [YARA-L](google-secops-yaral/waf-load-balancer/waf_admin_endpoint_external_scan.yaral) | â€” | â€” |
| waf-load-balancer | waf_api_rate_limit_or_403_spike | SIEM Only | [YARA-L](google-secops-yaral/waf-load-balancer/waf_api_rate_limit_or_403_spike.yaral) | â€” | â€” |
| waf-load-balancer | waf_http_smuggling_or_cl_te_anomaly | SIEM Only | [YARA-L](google-secops-yaral/waf-load-balancer/waf_http_smuggling_or_cl_te_anomaly.yaral) | â€” | â€” |
| waf-load-balancer | waf_path_traversal_lfi_attempt | SIEM Only | [YARA-L](google-secops-yaral/waf-load-balancer/waf_path_traversal_lfi_attempt.yaral) | â€” | â€” |
| waf-load-balancer | waf_policy_mode_changed_to_detect_only | SIEM Only | [YARA-L](google-secops-yaral/waf-load-balancer/waf_policy_mode_changed_to_detect_only.yaral) | â€” | â€” |
| waf-load-balancer | waf_rce_jndi_or_ssti_payload | SIEM Only | [YARA-L](google-secops-yaral/waf-load-balancer/waf_rce_jndi_or_ssti_payload.yaral) | â€” | â€” |
| waf-load-balancer | waf_scanner_user_agent_burst | SIEM Only | [YARA-L](google-secops-yaral/waf-load-balancer/waf_scanner_user_agent_burst.yaral) | â€” | â€” |
| waf-load-balancer | waf_sql_injection_probe_allowed_or_burst | SIEM Only | [YARA-L](google-secops-yaral/waf-load-balancer/waf_sql_injection_probe_allowed_or_burst.yaral) | â€” | â€” |
| waf-load-balancer | waf_ssrf_cloud_metadata_169_254_probe | SIEM Only | [YARA-L](google-secops-yaral/waf-load-balancer/waf_ssrf_cloud_metadata_169_254_probe.yaral) | â€” | â€” |
| waf-load-balancer | waf_webshell_access_pattern | SIEM Only | [YARA-L](google-secops-yaral/waf-load-balancer/waf_webshell_access_pattern.yaral) | â€” | â€” |
| web-proxy | ckc_bot_polling | SIEM Only | [YARA-L](google-secops-yaral/web-proxy/ckc_bot_polling.yaral) | — | — |
| web-proxy | ckc_drive_by_verdict | SIEM Only | [YARA-L](google-secops-yaral/web-proxy/ckc_drive_by_verdict.yaral) | — | — |
| web-proxy | proxy_access_to_pastebin_or_anonymous_file_share | SIEM Only | [YARA-L](google-secops-yaral/web-proxy/proxy_access_to_pastebin_or_anonymous_file_share.yaral) | â€” | â€” |
| web-proxy | proxy_cryptomining_pool_domain_access | SIEM Only | [YARA-L](google-secops-yaral/web-proxy/proxy_cryptomining_pool_domain_access.yaral) | â€” | â€” |
| web-proxy | proxy_executable_download_raw_ip | SIEM Only | [YARA-L](google-secops-yaral/web-proxy/proxy_executable_download_raw_ip.yaral) | â€” | â€” |
| web-proxy | proxy_high_volume_http_post_exfil | SIEM Only | [YARA-L](google-secops-yaral/web-proxy/proxy_high_volume_http_post_exfil.yaral) | â€” | â€” |
| web-proxy | proxy_http_connect_tunneling_nonstandard_port | SIEM Only | [YARA-L](google-secops-yaral/web-proxy/proxy_http_connect_tunneling_nonstandard_port.yaral) | â€” | â€” |
| web-proxy | proxy_script_or_archive_download_from_cloud_storage | SIEM Only | [YARA-L](google-secops-yaral/web-proxy/proxy_script_or_archive_download_from_cloud_storage.yaral) | â€” | â€” |
| web-proxy | proxy_sensitive_repository_file_success | SIEM Only | [YARA-L](google-secops-yaral/web-proxy/proxy_sensitive_repository_file_success.yaral) | â€” | â€” |
| web-proxy | proxy_ssl_tls_inspection_bypass_or_self_signed | SIEM Only | [YARA-L](google-secops-yaral/web-proxy/proxy_ssl_tls_inspection_bypass_or_self_signed.yaral) | â€” | â€” |
| web-proxy | proxy_suspicious_user_agent_curl_python_powershell | SIEM Only | [YARA-L](google-secops-yaral/web-proxy/proxy_suspicious_user_agent_curl_python_powershell.yaral) | â€” | â€” |
| web-proxy | proxy_telegram_or_discord_webhook_c2 | SIEM Only | [YARA-L](google-secops-yaral/web-proxy/proxy_telegram_or_discord_webhook_c2.yaral) | â€” | â€” |
| web-proxy | proxy_uncommon_risky_tld_access | SIEM Only | [YARA-L](google-secops-yaral/web-proxy/proxy_uncommon_risky_tld_access.yaral) | â€” | â€” |
| web-proxy | v20_webhook_upload | SIEM Only | [YARA-L](google-secops-yaral/web-proxy/v20_webhook_upload.yaral) | — | — |
| windows-endpoint | adfs_dkm_container_access_or_enum | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/adfs_dkm_container_access_or_enum.yaral) | [CQL](crowdstrike-cql/windows-endpoint/adfs_dkm_container_access_or_enum.cql) | [S1](sentinelone-dv/windows-endpoint/adfs_dkm_container_access_or_enum.s1ql) |
| windows-endpoint | audit_public_path_prepend | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/audit_public_path_prepend.yaral) | [CQL](crowdstrike-cql/windows-endpoint/audit_public_path_prepend.cql) | [S1](sentinelone-dv/windows-endpoint/audit_public_path_prepend.s1ql) |
| windows-endpoint | audit_remote_com_shell | SIEM Only | [YARA-L](google-secops-yaral/windows-endpoint/audit_remote_com_shell.yaral) | — | — |
| windows-endpoint | audit_startup_shortcut_shell | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/audit_startup_shortcut_shell.yaral) | [CQL](crowdstrike-cql/windows-endpoint/audit_startup_shortcut_shell.cql) | [S1](sentinelone-dv/windows-endpoint/audit_startup_shortcut_shell.s1ql) |
| windows-endpoint | audit_word_template_replace | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/audit_word_template_replace.yaral) | [CQL](crowdstrike-cql/windows-endpoint/audit_word_template_replace.cql) | [S1](sentinelone-dv/windows-endpoint/audit_word_template_replace.s1ql) |
| windows-endpoint | byovd_edr_killer_driver_load_user_path | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/byovd_edr_killer_driver_load_user_path.yaral) | [CQL](crowdstrike-cql/windows-endpoint/byovd_edr_killer_driver_load_user_path.cql) | [S1](sentinelone-dv/windows-endpoint/byovd_edr_killer_driver_load_user_path.s1ql) |
| windows-endpoint | ckc_audit_clear | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/ckc_audit_clear.yaral) | [CQL](crowdstrike-cql/windows-endpoint/ckc_audit_clear.cql) | [S1](sentinelone-dv/windows-endpoint/ckc_audit_clear.s1ql) |
| windows-endpoint | ckc_certutil_transfer | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/ckc_certutil_transfer.yaral) | [CQL](crowdstrike-cql/windows-endpoint/ckc_certutil_transfer.cql) | [S1](sentinelone-dv/windows-endpoint/ckc_certutil_transfer.s1ql) |
| windows-endpoint | ckc_delete_backup_catalog | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/ckc_delete_backup_catalog.yaral) | [CQL](crowdstrike-cql/windows-endpoint/ckc_delete_backup_catalog.cql) | [S1](sentinelone-dv/windows-endpoint/ckc_delete_backup_catalog.s1ql) |
| windows-endpoint | ckc_lsass_dump | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/ckc_lsass_dump.yaral) | [CQL](crowdstrike-cql/windows-endpoint/ckc_lsass_dump.cql) | [S1](sentinelone-dv/windows-endpoint/ckc_lsass_dump.s1ql) |
| windows-endpoint | ckc_mshta_remote | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/ckc_mshta_remote.yaral) | [CQL](crowdstrike-cql/windows-endpoint/ckc_mshta_remote.cql) | [S1](sentinelone-dv/windows-endpoint/ckc_mshta_remote.s1ql) |
| windows-endpoint | ckc_rmm_unattended | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/ckc_rmm_unattended.yaral) | [CQL](crowdstrike-cql/windows-endpoint/ckc_rmm_unattended.cql) | [S1](sentinelone-dv/windows-endpoint/ckc_rmm_unattended.s1ql) |
| windows-endpoint | ckc_sap_shell | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/ckc_sap_shell.yaral) | [CQL](crowdstrike-cql/windows-endpoint/ckc_sap_shell.cql) | [S1](sentinelone-dv/windows-endpoint/ckc_sap_shell.s1ql) |
| windows-endpoint | ckc_service_temp | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/ckc_service_temp.yaral) | [CQL](crowdstrike-cql/windows-endpoint/ckc_service_temp.cql) | [S1](sentinelone-dv/windows-endpoint/ckc_service_temp.s1ql) |
| windows-endpoint | ckc_sql_encoded_ps | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/ckc_sql_encoded_ps.yaral) | [CQL](crowdstrike-cql/windows-endpoint/ckc_sql_encoded_ps.cql) | [S1](sentinelone-dv/windows-endpoint/ckc_sql_encoded_ps.s1ql) |
| windows-endpoint | ckc_task_encoded | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/ckc_task_encoded.yaral) | [CQL](crowdstrike-cql/windows-endpoint/ckc_task_encoded.cql) | [S1](sentinelone-dv/windows-endpoint/ckc_task_encoded.s1ql) |
| windows-endpoint | ckc_word_encoded_ps | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/ckc_word_encoded_ps.yaral) | [CQL](crowdstrike-cql/windows-endpoint/ckc_word_encoded_ps.cql) | [S1](sentinelone-dv/windows-endpoint/ckc_word_encoded_ps.s1ql) |
| windows-endpoint | clickfix_fake_captcha_shell_execution | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/clickfix_fake_captcha_shell_execution.yaral) | [CQL](crowdstrike-cql/windows-endpoint/clickfix_fake_captcha_shell_execution.cql) | [S1](sentinelone-dv/windows-endpoint/clickfix_fake_captcha_shell_execution.s1ql) |
| windows-endpoint | detect_outlook_remote_homepage | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/detect_outlook_remote_homepage.yaral) | [CQL](crowdstrike-cql/windows-endpoint/detect_outlook_remote_homepage.cql) | [S1](sentinelone-dv/windows-endpoint/detect_outlook_remote_homepage.s1ql) |
| windows-endpoint | gap_appinit_library | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/gap_appinit_library.yaral) | [CQL](crowdstrike-cql/windows-endpoint/gap_appinit_library.cql) | [S1](sentinelone-dv/windows-endpoint/gap_appinit_library.s1ql) |
| windows-endpoint | gap_bits_shell_notify | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/gap_bits_shell_notify.yaral) | [CQL](crowdstrike-cql/windows-endpoint/gap_bits_shell_notify.cql) | [S1](sentinelone-dv/windows-endpoint/gap_bits_shell_notify.s1ql) |
| windows-endpoint | gap_disable_powershell_log | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/gap_disable_powershell_log.yaral) | [CQL](crowdstrike-cql/windows-endpoint/gap_disable_powershell_log.cql) | [S1](sentinelone-dv/windows-endpoint/gap_disable_powershell_log.s1ql) |
| windows-endpoint | gap_ifeo_debugger | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/gap_ifeo_debugger.yaral) | [CQL](crowdstrike-cql/windows-endpoint/gap_ifeo_debugger.cql) | [S1](sentinelone-dv/windows-endpoint/gap_ifeo_debugger.s1ql) |
| windows-endpoint | gap_mavinject_library | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/gap_mavinject_library.yaral) | [CQL](crowdstrike-cql/windows-endpoint/gap_mavinject_library.cql) | [S1](sentinelone-dv/windows-endpoint/gap_mavinject_library.s1ql) |
| windows-endpoint | gap_odbc_temp_library | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/gap_odbc_temp_library.yaral) | [CQL](crowdstrike-cql/windows-endpoint/gap_odbc_temp_library.cql) | [S1](sentinelone-dv/windows-endpoint/gap_odbc_temp_library.s1ql) |
| windows-endpoint | gap_rdp_console_redirect | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/gap_rdp_console_redirect.yaral) | [CQL](crowdstrike-cql/windows-endpoint/gap_rdp_console_redirect.cql) | [S1](sentinelone-dv/windows-endpoint/gap_rdp_console_redirect.s1ql) |
| windows-endpoint | gap_temp_root_certificate | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/gap_temp_root_certificate.yaral) | [CQL](crowdstrike-cql/windows-endpoint/gap_temp_root_certificate.cql) | [S1](sentinelone-dv/windows-endpoint/gap_temp_root_certificate.s1ql) |
| windows-endpoint | gap_winlogon_password_query | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/gap_winlogon_password_query.yaral) | [CQL](crowdstrike-cql/windows-endpoint/gap_winlogon_password_query.cql) | [S1](sentinelone-dv/windows-endpoint/gap_winlogon_password_query.s1ql) |
| windows-endpoint | iis_shell_or_web_script_write | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/iis_shell_or_web_script_write.yaral) | [CQL](crowdstrike-cql/windows-endpoint/iis_shell_or_web_script_write.cql) | [S1](sentinelone-dv/windows-endpoint/iis_shell_or_web_script_write.s1ql) |
| windows-endpoint | infostealer_browser_cookie_cred_access | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/infostealer_browser_cookie_cred_access.yaral) | [CQL](crowdstrike-cql/windows-endpoint/infostealer_browser_cookie_cred_access.cql) | [S1](sentinelone-dv/windows-endpoint/infostealer_browser_cookie_cred_access.s1ql) |
| windows-endpoint | lsa_secrets_registry_query | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/lsa_secrets_registry_query.yaral) | [CQL](crowdstrike-cql/windows-endpoint/lsa_secrets_registry_query.cql) | [S1](sentinelone-dv/windows-endpoint/lsa_secrets_registry_query.s1ql) |
| windows-endpoint | p1_appcert_library | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/p1_appcert_library.yaral) | [CQL](crowdstrike-cql/windows-endpoint/p1_appcert_library.cql) | [S1](sentinelone-dv/windows-endpoint/p1_appcert_library.s1ql) |
| windows-endpoint | p1_lsa_notification_packages | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/p1_lsa_notification_packages.yaral) | [CQL](crowdstrike-cql/windows-endpoint/p1_lsa_notification_packages.cql) | [S1](sentinelone-dv/windows-endpoint/p1_lsa_notification_packages.s1ql) |
| windows-endpoint | p1_lsa_security_packages | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/p1_lsa_security_packages.yaral) | [CQL](crowdstrike-cql/windows-endpoint/p1_lsa_security_packages.cql) | [S1](sentinelone-dv/windows-endpoint/p1_lsa_security_packages.s1ql) |
| windows-endpoint | p1_office_test_library | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/p1_office_test_library.yaral) | [CQL](crowdstrike-cql/windows-endpoint/p1_office_test_library.cql) | [S1](sentinelone-dv/windows-endpoint/p1_office_test_library.s1ql) |
| windows-endpoint | p1_terminal_service_library | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/p1_terminal_service_library.yaral) | [CQL](crowdstrike-cql/windows-endpoint/p1_terminal_service_library.cql) | [S1](sentinelone-dv/windows-endpoint/p1_terminal_service_library.s1ql) |
| windows-endpoint | p1_time_provider_library | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/p1_time_provider_library.yaral) | [CQL](crowdstrike-cql/windows-endpoint/p1_time_provider_library.cql) | [S1](sentinelone-dv/windows-endpoint/p1_time_provider_library.s1ql) |
| windows-endpoint | p1_user_logon_script | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/p1_user_logon_script.yaral) | [CQL](crowdstrike-cql/windows-endpoint/p1_user_logon_script.cql) | [S1](sentinelone-dv/windows-endpoint/p1_user_logon_script.s1ql) |
| windows-endpoint | p1_winlogon_userinit | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/p1_winlogon_userinit.yaral) | [CQL](crowdstrike-cql/windows-endpoint/p1_winlogon_userinit.cql) | [S1](sentinelone-dv/windows-endpoint/p1_winlogon_userinit.s1ql) |
| windows-endpoint | priority_accessibility_debugger | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/priority_accessibility_debugger.yaral) | [CQL](crowdstrike-cql/windows-endpoint/priority_accessibility_debugger.cql) | [S1](sentinelone-dv/windows-endpoint/priority_accessibility_debugger.s1ql) |
| windows-endpoint | priority_active_setup_shell | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/priority_active_setup_shell.yaral) | [CQL](crowdstrike-cql/windows-endpoint/priority_active_setup_shell.cql) | [S1](sentinelone-dv/windows-endpoint/priority_active_setup_shell.s1ql) |
| windows-endpoint | priority_domain_cache_query | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/priority_domain_cache_query.yaral) | [CQL](crowdstrike-cql/windows-endpoint/priority_domain_cache_query.cql) | [S1](sentinelone-dv/windows-endpoint/priority_domain_cache_query.s1ql) |
| windows-endpoint | priority_gpp_secret_search | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/priority_gpp_secret_search.yaral) | [CQL](crowdstrike-cql/windows-endpoint/priority_gpp_secret_search.cql) | [S1](sentinelone-dv/windows-endpoint/priority_gpp_secret_search.s1ql) |
| windows-endpoint | priority_print_monitor_driver | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/priority_print_monitor_driver.yaral) | [CQL](crowdstrike-cql/windows-endpoint/priority_print_monitor_driver.cql) | [S1](sentinelone-dv/windows-endpoint/priority_print_monitor_driver.s1ql) |
| windows-endpoint | priority_profiler_public_library | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/priority_profiler_public_library.yaral) | [CQL](crowdstrike-cql/windows-endpoint/priority_profiler_public_library.cql) | [S1](sentinelone-dv/windows-endpoint/priority_profiler_public_library.s1ql) |
| windows-endpoint | priority_public_screensaver | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/priority_public_screensaver.yaral) | [CQL](crowdstrike-cql/windows-endpoint/priority_public_screensaver.cql) | [S1](sentinelone-dv/windows-endpoint/priority_public_screensaver.s1ql) |
| windows-endpoint | ransomware_recovery_denial | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/ransomware_recovery_denial.yaral) | [CQL](crowdstrike-cql/windows-endpoint/ransomware_recovery_denial.cql) | [S1](sentinelone-dv/windows-endpoint/ransomware_recovery_denial.s1ql) |
| windows-endpoint | review_apc_memory_markers | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/review_apc_memory_markers.yaral) | [CQL](crowdstrike-cql/windows-endpoint/review_apc_memory_markers.cql) | [S1](sentinelone-dv/windows-endpoint/review_apc_memory_markers.s1ql) |
| windows-endpoint | review_existing_token_impersonation | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/review_existing_token_impersonation.yaral) | [CQL](crowdstrike-cql/windows-endpoint/review_existing_token_impersonation.cql) | [S1](sentinelone-dv/windows-endpoint/review_existing_token_impersonation.s1ql) |
| windows-endpoint | review_gui_callback_markers | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/review_gui_callback_markers.yaral) | [CQL](crowdstrike-cql/windows-endpoint/review_gui_callback_markers.cql) | [S1](sentinelone-dv/windows-endpoint/review_gui_callback_markers.s1ql) |
| windows-endpoint | review_list_callback_markers | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/review_list_callback_markers.yaral) | [CQL](crowdstrike-cql/windows-endpoint/review_list_callback_markers.cql) | [S1](sentinelone-dv/windows-endpoint/review_list_callback_markers.s1ql) |
| windows-endpoint | review_lsa_profile_package | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/review_lsa_profile_package.yaral) | [CQL](crowdstrike-cql/windows-endpoint/review_lsa_profile_package.cql) | [S1](sentinelone-dv/windows-endpoint/review_lsa_profile_package.s1ql) |
| windows-endpoint | review_managed_memory_load | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/review_managed_memory_load.yaral) | [CQL](crowdstrike-cql/windows-endpoint/review_managed_memory_load.cql) | [S1](sentinelone-dv/windows-endpoint/review_managed_memory_load.s1ql) |
| windows-endpoint | review_native_thread_memory | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/review_native_thread_memory.yaral) | [CQL](crowdstrike-cql/windows-endpoint/review_native_thread_memory.cql) | [S1](sentinelone-dv/windows-endpoint/review_native_thread_memory.s1ql) |
| windows-endpoint | review_new_token_impersonation | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/review_new_token_impersonation.yaral) | [CQL](crowdstrike-cql/windows-endpoint/review_new_token_impersonation.cql) | [S1](sentinelone-dv/windows-endpoint/review_new_token_impersonation.s1ql) |
| windows-endpoint | review_ntds_cracking | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/review_ntds_cracking.yaral) | [CQL](crowdstrike-cql/windows-endpoint/review_ntds_cracking.cql) | [S1](sentinelone-dv/windows-endpoint/review_ntds_cracking.s1ql) |
| windows-endpoint | review_pe_image_markers | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/review_pe_image_markers.yaral) | [CQL](crowdstrike-cql/windows-endpoint/review_pe_image_markers.cql) | [S1](sentinelone-dv/windows-endpoint/review_pe_image_markers.s1ql) |
| windows-endpoint | review_service_public_image | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/review_service_public_image.yaral) | [CQL](crowdstrike-cql/windows-endpoint/review_service_public_image.cql) | [S1](sentinelone-dv/windows-endpoint/review_service_public_image.s1ql) |
| windows-endpoint | review_service_root_program | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/review_service_root_program.yaral) | [CQL](crowdstrike-cql/windows-endpoint/review_service_root_program.cql) | [S1](sentinelone-dv/windows-endpoint/review_service_root_program.s1ql) |
| windows-endpoint | review_thread_context_change | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/review_thread_context_change.yaral) | [CQL](crowdstrike-cql/windows-endpoint/review_thread_context_change.cql) | [S1](sentinelone-dv/windows-endpoint/review_thread_context_change.s1ql) |
| windows-endpoint | review_tls_callback_write | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/review_tls_callback_write.yaral) | [CQL](crowdstrike-cql/windows-endpoint/review_tls_callback_write.cql) | [S1](sentinelone-dv/windows-endpoint/review_tls_callback_write.s1ql) |
| windows-endpoint | review_token_shell_markers | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/review_token_shell_markers.yaral) | [CQL](crowdstrike-cql/windows-endpoint/review_token_shell_markers.cql) | [S1](sentinelone-dv/windows-endpoint/review_token_shell_markers.s1ql) |
| windows-endpoint | review_transaction_section_markers | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/review_transaction_section_markers.yaral) | [CQL](crowdstrike-cql/windows-endpoint/review_transaction_section_markers.cql) | [S1](sentinelone-dv/windows-endpoint/review_transaction_section_markers.s1ql) |
| windows-endpoint | review_vault_script_parent | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/review_vault_script_parent.yaral) | [CQL](crowdstrike-cql/windows-endpoint/review_vault_script_parent.cql) | [S1](sentinelone-dv/windows-endpoint/review_vault_script_parent.s1ql) |
| windows-endpoint | review_window_extra_markers | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/review_window_extra_markers.yaral) | [CQL](crowdstrike-cql/windows-endpoint/review_window_extra_markers.cql) | [S1](sentinelone-dv/windows-endpoint/review_window_extra_markers.s1ql) |
| windows-endpoint | rmm_tool_user_path_execution | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/rmm_tool_user_path_execution.yaral) | [CQL](crowdstrike-cql/windows-endpoint/rmm_tool_user_path_execution.cql) | [S1](sentinelone-dv/windows-endpoint/rmm_tool_user_path_execution.s1ql) |
| windows-endpoint | script_or_office_remote_thread | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/script_or_office_remote_thread.yaral) | [CQL](crowdstrike-cql/windows-endpoint/script_or_office_remote_thread.cql) | [S1](sentinelone-dv/windows-endpoint/script_or_office_remote_thread.s1ql) |
| windows-endpoint | signal_authentication_package | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/signal_authentication_package.yaral) | [CQL](crowdstrike-cql/windows-endpoint/signal_authentication_package.cql) | [S1](sentinelone-dv/windows-endpoint/signal_authentication_package.s1ql) |
| windows-endpoint | signal_bulk_download_unblock | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/signal_bulk_download_unblock.yaral) | [CQL](crowdstrike-cql/windows-endpoint/signal_bulk_download_unblock.cql) | [S1](sentinelone-dv/windows-endpoint/signal_bulk_download_unblock.s1ql) |
| windows-endpoint | signal_extension_insecure_update | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/signal_extension_insecure_update.yaral) | [CQL](crowdstrike-cql/windows-endpoint/signal_extension_insecure_update.cql) | [S1](sentinelone-dv/windows-endpoint/signal_extension_insecure_update.s1ql) |
| windows-endpoint | signal_iis_public_module | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/signal_iis_public_module.yaral) | [CQL](crowdstrike-cql/windows-endpoint/signal_iis_public_module.cql) | [S1](sentinelone-dv/windows-endpoint/signal_iis_public_module.s1ql) |
| windows-endpoint | signal_network_provider_library | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/signal_network_provider_library.yaral) | [CQL](crowdstrike-cql/windows-endpoint/signal_network_provider_library.cql) | [S1](sentinelone-dv/windows-endpoint/signal_network_provider_library.s1ql) |
| windows-endpoint | signal_outlook_addin_load | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/signal_outlook_addin_load.yaral) | [CQL](crowdstrike-cql/windows-endpoint/signal_outlook_addin_load.cql) | [S1](sentinelone-dv/windows-endpoint/signal_outlook_addin_load.s1ql) |
| windows-endpoint | signal_print_processor_library | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/signal_print_processor_library.yaral) | [CQL](crowdstrike-cql/windows-endpoint/signal_print_processor_library.cql) | [S1](sentinelone-dv/windows-endpoint/signal_print_processor_library.s1ql) |
| windows-endpoint | signal_profile_append | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/signal_profile_append.yaral) | [CQL](crowdstrike-cql/windows-endpoint/signal_profile_append.cql) | [S1](sentinelone-dv/windows-endpoint/signal_profile_append.s1ql) |
| windows-endpoint | signal_shim_install | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/signal_shim_install.yaral) | [CQL](crowdstrike-cql/windows-endpoint/signal_shim_install.cql) | [S1](sentinelone-dv/windows-endpoint/signal_shim_install.s1ql) |
| windows-endpoint | signal_temporary_vsix | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/signal_temporary_vsix.yaral) | [CQL](crowdstrike-cql/windows-endpoint/signal_temporary_vsix.cql) | [S1](sentinelone-dv/windows-endpoint/signal_temporary_vsix.s1ql) |
| windows-endpoint | signal_user_com_library | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/signal_user_com_library.yaral) | [CQL](crowdstrike-cql/windows-endpoint/signal_user_com_library.cql) | [S1](sentinelone-dv/windows-endpoint/signal_user_com_library.s1ql) |
| windows-endpoint | v20_archive_sensitive_files | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/v20_archive_sensitive_files.yaral) | [CQL](crowdstrike-cql/windows-endpoint/v20_archive_sensitive_files.cql) | [S1](sentinelone-dv/windows-endpoint/v20_archive_sensitive_files.s1ql) |
| windows-endpoint | v20_firewall_all_off | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/v20_firewall_all_off.yaral) | [CQL](crowdstrike-cql/windows-endpoint/v20_firewall_all_off.cql) | [S1](sentinelone-dv/windows-endpoint/v20_firewall_all_off.s1ql) |
| windows-endpoint | v20_ide_tunnel_service | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/v20_ide_tunnel_service.yaral) | [CQL](crowdstrike-cql/windows-endpoint/v20_ide_tunnel_service.cql) | [S1](sentinelone-dv/windows-endpoint/v20_ide_tunnel_service.s1ql) |
| windows-endpoint | v20_msbuild_temp_project | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/v20_msbuild_temp_project.yaral) | [CQL](crowdstrike-cql/windows-endpoint/v20_msbuild_temp_project.cql) | [S1](sentinelone-dv/windows-endpoint/v20_msbuild_temp_project.s1ql) |
| windows-endpoint | v20_msiexec_remote_quiet | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/v20_msiexec_remote_quiet.yaral) | [CQL](crowdstrike-cql/windows-endpoint/v20_msiexec_remote_quiet.cql) | [S1](sentinelone-dv/windows-endpoint/v20_msiexec_remote_quiet.s1ql) |
| windows-endpoint | v20_netsh_helper | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/v20_netsh_helper.yaral) | [CQL](crowdstrike-cql/windows-endpoint/v20_netsh_helper.cql) | [S1](sentinelone-dv/windows-endpoint/v20_netsh_helper.s1ql) |
| windows-endpoint | v20_safeboot_config | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/v20_safeboot_config.yaral) | [CQL](crowdstrike-cql/windows-endpoint/v20_safeboot_config.cql) | [S1](sentinelone-dv/windows-endpoint/v20_safeboot_config.s1ql) |
| windows-endpoint | veeam_or_iis_shell_or_recovery_deletion | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/veeam_or_iis_shell_or_recovery_deletion.yaral) | [CQL](crowdstrike-cql/windows-endpoint/veeam_or_iis_shell_or_recovery_deletion.cql) | [S1](sentinelone-dv/windows-endpoint/veeam_or_iis_shell_or_recovery_deletion.s1ql) |
| windows-endpoint | watch_domain_manager_override | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/watch_domain_manager_override.yaral) | [CQL](crowdstrike-cql/windows-endpoint/watch_domain_manager_override.cql) | [S1](sentinelone-dv/windows-endpoint/watch_domain_manager_override.s1ql) |
| windows-endpoint | watch_sip_provider_redirect | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/watch_sip_provider_redirect.yaral) | [CQL](crowdstrike-cql/windows-endpoint/watch_sip_provider_redirect.cql) | [S1](sentinelone-dv/windows-endpoint/watch_sip_provider_redirect.s1ql) |
| windows-endpoint | watch_test_signing_enabled | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/watch_test_signing_enabled.yaral) | [CQL](crowdstrike-cql/windows-endpoint/watch_test_signing_enabled.cql) | [S1](sentinelone-dv/windows-endpoint/watch_test_signing_enabled.s1ql) |
| windows-endpoint | watch_user_settings_redirect | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/watch_user_settings_redirect.yaral) | [CQL](crowdstrike-cql/windows-endpoint/watch_user_settings_redirect.cql) | [S1](sentinelone-dv/windows-endpoint/watch_user_settings_redirect.s1ql) |
| windows-endpoint | watch_user_text_handler | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/watch_user_text_handler.yaral) | [CQL](crowdstrike-cql/windows-endpoint/watch_user_text_handler.cql) | [S1](sentinelone-dv/windows-endpoint/watch_user_text_handler.s1ql) |
| windows-endpoint | win_audit_log_cleared_wevtutil | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/win_audit_log_cleared_wevtutil.yaral) | [CQL](crowdstrike-cql/windows-endpoint/win_audit_log_cleared_wevtutil.cql) | [S1](sentinelone-dv/windows-endpoint/win_audit_log_cleared_wevtutil.s1ql) |
| windows-endpoint | win_defender_or_security_service_tamper | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/win_defender_or_security_service_tamper.yaral) | [CQL](crowdstrike-cql/windows-endpoint/win_defender_or_security_service_tamper.cql) | [S1](sentinelone-dv/windows-endpoint/win_defender_or_security_service_tamper.s1ql) |
| windows-endpoint | win_lolbin_certutil_bitsadmin_download | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/win_lolbin_certutil_bitsadmin_download.yaral) | [CQL](crowdstrike-cql/windows-endpoint/win_lolbin_certutil_bitsadmin_download.cql) | [S1](sentinelone-dv/windows-endpoint/win_lolbin_certutil_bitsadmin_download.s1ql) |
| windows-endpoint | win_lsass_credential_dump_access | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/win_lsass_credential_dump_access.yaral) | [CQL](crowdstrike-cql/windows-endpoint/win_lsass_credential_dump_access.cql) | [S1](sentinelone-dv/windows-endpoint/win_lsass_credential_dump_access.s1ql) |
| windows-endpoint | win_mshta_rundll32_regsvr32_proxy_exec | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/win_mshta_rundll32_regsvr32_proxy_exec.yaral) | [CQL](crowdstrike-cql/windows-endpoint/win_mshta_rundll32_regsvr32_proxy_exec.cql) | [S1](sentinelone-dv/windows-endpoint/win_mshta_rundll32_regsvr32_proxy_exec.s1ql) |
| windows-endpoint | win_registry_run_key_modification | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/win_registry_run_key_modification.yaral) | [CQL](crowdstrike-cql/windows-endpoint/win_registry_run_key_modification.cql) | [S1](sentinelone-dv/windows-endpoint/win_registry_run_key_modification.s1ql) |
| windows-endpoint | win_sam_system_ntds_hive_dump | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/win_sam_system_ntds_hive_dump.yaral) | [CQL](crowdstrike-cql/windows-endpoint/win_sam_system_ntds_hive_dump.cql) | [S1](sentinelone-dv/windows-endpoint/win_sam_system_ntds_hive_dump.s1ql) |
| windows-endpoint | win_scheduled_task_or_service_persistence | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/win_scheduled_task_or_service_persistence.yaral) | [CQL](crowdstrike-cql/windows-endpoint/win_scheduled_task_or_service_persistence.cql) | [S1](sentinelone-dv/windows-endpoint/win_scheduled_task_or_service_persistence.s1ql) |
| windows-endpoint | win_suspicious_encoded_powershell | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/win_suspicious_encoded_powershell.yaral) | [CQL](crowdstrike-cql/windows-endpoint/win_suspicious_encoded_powershell.cql) | [S1](sentinelone-dv/windows-endpoint/win_suspicious_encoded_powershell.s1ql) |
| windows-endpoint | win_wmi_event_subscription_persistence | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/win_wmi_event_subscription_persistence.yaral) | [CQL](crowdstrike-cql/windows-endpoint/win_wmi_event_subscription_persistence.cql) | [S1](sentinelone-dv/windows-endpoint/win_wmi_event_subscription_persistence.s1ql) |
| windows-endpoint | windows_blf_write_and_system_shell | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/windows_blf_write_and_system_shell.yaral) | [CQL](crowdstrike-cql/windows-endpoint/windows_blf_write_and_system_shell.cql) | [S1](sentinelone-dv/windows-endpoint/windows_blf_write_and_system_shell.s1ql) |
| windows-endpoint | winrm_encoded_powershell_child | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/winrm_encoded_powershell_child.yaral) | [CQL](crowdstrike-cql/windows-endpoint/winrm_encoded_powershell_child.cql) | [S1](sentinelone-dv/windows-endpoint/winrm_encoded_powershell_child.s1ql) |
