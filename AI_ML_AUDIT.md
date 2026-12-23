# AI and ML detection audit

[Repository index](README.md#complete-rule-index) · [Framework review](#framework-review) · [Deployment](#deployment) · [Replay checks](#replay-before-enabling)

The [AI/ML directory](google-secops-yaral/ai-ml-threats/) contains 55 SecOps rules, including 47 SIEM-only detections and eight with endpoint hunts. Names of existing SecOps rules remain stable for deployments. Automation speed, authentication events and industrial activity cannot identify an AI operator. Treat generic rules as supporting evidence. A recorded API request can fail. Inspect the response, affected resource and authorization before declaring impact.

The [kill chain pack](kill-chain/README.md) adds three SIEM-only signals for OpenAI service account proliferation and high inference volume on Bedrock and Vertex AI. Review overlap with the discovery correlations before enabling them.

## Enterprise ATT&CK v20.1

The [T1685.007 correlation](google-secops-yaral/ai-ml-threats/review_injection_defense_omission.yaral) links an allowed injection finding to a mandatory check skipped in the same automated investigation. It requires independent scanner and workflow records with matching run IDs and input digests. Check [collection and replay requirements](attack/README.md#review-of-7-p1-gaps) and exclude outages before attributing the omission to the input.

The [T1700 correlation](google-secops-yaral/ai-ml-threats/p1_agent_sensitive_delivery.yaral) links an allowed injection verdict to completed sensitive agent egress for one actor and run. The link is partial evidence. Verify the responsible tool and instruction using the [P1 deployment guide](attack/README.md#p1-review).

The direct and indirect prompt injection rules map T1699 and T1698 separately. Populate ai_direct_injection_verdicts and ai_indirect_injection_verdicts with disjoint exact positive gateway rule names. Determine provenance from trusted event context before classification. Both use ai_gateway_products and require ALLOW. If a provider cannot distinguish user input from retrieved content, keep only the generic alert. Disable or deduplicate overlapping generic results. These observations do not prove successful instructions or model compromise.

## Framework review

The [framework crosswalk](README.md#owasp-llm-and-mitre-atlas-coverage) covers all ten OWASP risk areas. The following 12 additions include two host hunts. The remaining ten need central decision, audit or proxy logs.

### Gateway and application evidence

Use one normalized finding per decision. Scope ai_gateway_products to trusted gateway or application product names. Match exact STRING values in security_result.rule_name using the four lists below. Require ALLOW to describe the final decision for that finding. If an event mixes blocked and allowed assessments, split it upstream. Do not use policy names logged on every evaluation. These rules require actual positive findings from the listed controls. They cannot infer outcomes from a generic inference API event.

| Rule suffix | Required list and positive evidence |
|---|---|
| response_sensitive_data_allowed | ai_response_dlp_rules for sensitive output findings from the response path only. Exclude redacted answers and input DLP checks. |
| hidden_context_canary_returned | ai_context_canary_rules for an output match against a unique, non-secret marker placed in protected system instructions. Exclude user input echoes. Rotate markers and keep their values out of alerts. |
| response_grounding_failures | ai_grounding_failure_rules for an explicit failed grounding threshold. Populate target.application and emit one record per response. Deduplicate retries. Review five events in ten minutes. A relevance-only failure does not qualify. See [Bedrock contextual grounding fields](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_GuardrailContextualGroundingFilter.html). |
| output_unsafe_sink_allowed | ai_unsafe_sink_rules for application traces that link generated output to an execution boundary where validation failed but processing continued. Prompt text or an unrelated shell launch is insufficient. |

The existing ai_llm_hosts list scopes the new throttle rule. Verify decrypted proxy metadata includes user ID, hostname, URL path, POST method and HTTP status. The threshold is 30 distinct 429 events per user and host in five minutes. Check legitimate retries and shared quotas. Request counts do not measure cost.

### Cloud change controls

Use [CloudTrail mappings](https://docs.cloud.google.com/chronicle/docs/reference/aws-cloudtrail-field-map). Verify event source in target.application, event name in metadata.product_event_type and the actual normalized principal.user.userid. Use exact STRING lists scoped to the account and environment. Handle assumed-role session identifiers before matching. Empty approval lists can alert on every identified principal. A request may have failed. Review authorization, affected resource and change ticket before escalation.

| Rules | Setup |
|---|---|
| Bedrock action group changes | ai_agent_publishers contains authorized [action group](https://docs.aws.amazon.com/bedrock/latest/userguide/agents-action-edit.html) editors. Review the changed tool schema and executor. |
| Bedrock direct ingestion or deletion | ai_knowledge_writers contains authorized [knowledge base publishers](https://docs.aws.amazon.com/bedrock/latest/userguide/kb-direct-ingestion.html). Check coverage for both API events. Sync jobs are outside this rule. |
| S3 training object changes | Enable S3 object data events. Populate ai_training_resources with exact protected target.resource.name values and ai_training_writers with approved principals. Confirm whether the parser emits an object or bucket ARN. Use dedicated training buckets if only the bucket is available. |
| S3 Vectors reads and mutations | Enable [S3 Vectors data events](https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-vectors-logging.html). Populate ai_vector_readers and ai_vector_writers separately. Read thresholds count requests, not vectors. Routine similarity queries are excluded. |

### Endpoint visibility

The two [vLLM serving](https://docs.vllm.ai/en/latest/cli/serve/) hunts inspect process launches for explicit trust of model repository code or the built-in demo tool server. Both require process image and command-line telemetry. They cover CLI launches, including common Python launchers. Library calls, hidden arguments, configuration-only flags and unmonitored containers may be missed. SentinelOne uses substring filters, so inspect arguments for exact flag boundaries. Confirm the model revision, deployment approval and sandbox policy. The queries do not project command lines containing potential credentials into SIEM outcomes or Falcon tables.

### Replay checks

- An allowed response with a canary finding should match. A blocked response or request-only finding should not.
- Compare four and five unique grounding findings for one application. Split the five across two applications as a negative control.
- Compare an approved writer and an unknown writer targeting the same protected resource. Verify that missing identity fields do not silently eliminate expected events.
- Compare 19 and 20 vector read requests. A normal QueryVectors request should not contribute.
- Compare 29 and 30 throttled inference calls. HTTP 200, unrelated paths and distinct users must not contribute to the same count.
- Compare vLLM serving with either risky flag against a normal launch, an explicit negative flag and a different executable. Test the raw event in each vendor editor before scheduling.

## Prompt, tool and data protection coverage

The 13 additional rules include ten SIEM-only detections and three endpoint hunts. Start in monitor mode. The thresholds are starting points. Validate each required field on actual tenant events. A missing user, host or session grouping key prevents a match.

| Area | Signals | What to verify |
|---|---|---|
| Prompt injection | An allowed positive injection verdict, and an allowed sensitive tool call within five minutes after such a verdict | Match the actor and an end-to-end agent session ID. The original blocked-probe burst remains separate. Sequence alone cannot prove that content caused the tool call. |
| MCP | Allowed sensitive tool invocation on an unapproved server, configuration file write, remote Claude Code server registration | Check server ownership, config diff, writer process and tool arguments in restricted logs. Registration and writes do not prove execution. |
| Agent misuse | Claude Code permission bypass flag, cloud key creation request, five distinct secret resources in five minutes | Review CI exceptions, approved credential provisioning and secret rotation. Counts include attempts and may include separate secret versions. |
| Shadow AI | Ten allowed submissions in ten minutes or a single submission of at least 5 MiB | Check service approval and request type. Upload volume is a lead, not evidence of sensitive content. |
| Possible LLM data loss | Separate allowed and blocked DLP matches, plus an agent secret read followed within five minutes by an unsanctioned submission | Verify whether the upload completed. The sequence links an identity, not the actual secret value. |

### Source requirements

Use exact STRING reference lists. Populate all lists required by a rule before enabling it. In particular an empty approval list will flag every otherwise matching server.

| Lists | Required normalized fields |
|---|---|
| ai_gateway_products, ai_injection_verdicts | Gateway metadata.product_name and security_result.rule_name. List only **positive** injection findings, never names of policies attached to every request. ALLOW must apply to the flagged request. |
| ai_mcp_products, ai_sensitive_tools, ai_approved_mcp_hosts | MCP audit product, exact tool names in target.resource.name and approved target.hostname values. Require metadata.product_event_type equal to tools/call and a gateway authorization decision. |
| ai_agent_ids | Existing inventory of normalized principal.user.userid values. Confirm CloudTrail target.application or Cloud Audit method names. Enable secret read audit logging and verify target.resource.name for the fan-out rule. |
| ai_llm_hosts, ai_unsanctioned_hosts | All monitored LLM upload hosts and the unsanctioned subset. Use bare hostnames, include relevant subdomains explicitly and exclude generic CDN hosts. Shared enterprise and personal domains require tenant-aware classification upstream. |
| ai_sensitive_dlp_rules | Exact security_result.rule_name values for positive outbound sensitive-data findings such as credentials or regulated data. Exclude generic app-control policies. |

The [MCP tools specification](https://modelcontextprotocol.io/specification/2026-07-28/server/tools) defines the method. The gateway must supply attribution and decisions. Map the same stable agent run identifier to network.session_id on both sides of the prompt-to-tool rule. Do not substitute unrelated TCP sessions. Plain DNS, model billing and API audit logs cannot supply tool authorization or prompt verdicts. Provider-specific logs such as [Model Armor](https://docs.cloud.google.com/chronicle/docs/ingestion/parser-list/gcp-model-armor-changelog) may require parser extensions to emit these fields.

Use one normalized NETWORK_HTTP event per submission with method, hostname, action and user. [Proxy field mappings](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/zscaler-webproxy) vary by format. The size rule needs network.sent_bytes. The DLP rules need the decision and finding on the same transaction, joined upstream if necessary. Do not combine unrelated decisions or multiple conflicting verdicts. No rule extracts prompt text, secret values, URL parameters or request bodies into outcomes.

Endpoint hunts cover writes to .mcp.json, .vscode/mcp.json, .cursor/mcp.json and claude_desktop_config.json plus native Claude CLI process launches. See [VS Code MCP configuration](https://code.visualstudio.com/docs/agents/run/manage-mcp-servers) and [Claude Code MCP](https://code.claude.com/docs/en/mcp). Confirm file write telemetry on each sensor. Renames, script wrappers and alternative argument layouts can escape these searches. The Falcon tables omit raw command lines because registration arguments can contain tokens. SentinelOne uses substring filters and can return extra candidates.

### Additional replay checks

- Compare an allowed positive injection verdict followed by a sensitive call with a reversed sequence and a different session. Only the first should correlate.
- Compare a listed sensitive tool on an approved and unapproved MCP server. Confirm ordinary tool discovery does not match.
- Compare a user sending 5 MiB to an unsanctioned host with the same upload to an approved host. Only the former should match the size rule.
- Replay a positive DLP rule with ALLOW and BLOCK separately. No upload should match both. Remove the DLP finding and verify that neither content rule fires.
- Compare five distinct secret resources with five reads of a single resource. Validate the agent ID across cloud and proxy logs before enabling the cross-source sequence.

## Review of the original ten

| Existing rule suffix | Change and deployment requirement |
|---|---|
| autonomous_adaptive_probing_loop | Replaced unrelated denials and generic GET activity with five blocked Bedrock discovery and three allowed inference calls for one actor/IP in two minutes. Requires both action values. No sequence claim. Replaced the old endpoint proxies with ai_cli_bedrock_logging_or_guardrail_delete. |
| cloud_agent_baseline_deviation | Use an agent inventory and specific IAM changes. No learned baseline. |
| coordinated_multi_plane_orchestration | Require a group change, IAM mutation and IAM shell command. Normalize the actor across all three sources. EDR supplies only the shell evidence. |
| human_impossible_speed_interactive_automation | Count AI CLI launches per host and user. Falcon uses fixed minutes. Aggregate individual SentinelOne results externally. Script wrappers can appear as Python or cmd and be missed. |
| iot_fleet_command_burst_synthetic_egress | Require listed devices, 30 command records and three destination IPs together. No novelty claim. |
| machine_identity_out_of_scope_api_abuse | Require listed agents and source IPs outside the approved list. No service-name heuristics. |
| ml_registry_training_data_bulk_access | Require 15 distinct resource names, exclude approved readers and separate reads from writes. Enable S3 object data events or equivalent storage reads. Check the resource naming pattern locally. |
| model_manipulation_guardrail_probe_burst | Require blocked verdicts with explicit content policy evidence. Needs gateway or inference security logs. Cloud audit alone may lack these fields. |
| ot_ics_algorithmic_control_loop_anomaly | Require controller inventory and protocol plus write markers in the same description. Read-only register activity is insufficient. |
| synthetic_identity_rapid_sensitive_access | Use creation as a time pivot for an allowed sensitive operation. Ordinary logins no longer qualify. Account age does not establish synthetic identity. |

## Deployment

Populate exact STRING lists before enabling the five inventory-dependent rules. Use ai_agent_ids and ai_approved_readers for normalized principal.user.userid values, ai_trusted_egress_ips and ai_iot_device_ips for principal.ip, and ai_ot_controller_ips for target.ip. Do not use empty exclusion lists. Verify IoT and OT descriptions against your actual parser. Separate tenants at ingestion or rule scope. Test shared NAT, release pipelines, approved service accounts and scheduled jobs.

The 12 new API rules use the following source mappings. Sequence rules correlate the actor and, for discovery, the IP. They do not prove two requests touched the same project, account, key or model. Review those identifiers before escalation. Counts include retries and long-running operation records.

- **Bedrock** uses [CloudTrail event mappings](https://docs.cloud.google.com/chronicle/docs/reference/aws-cloudtrail-field-map) for eventName, eventSource and actor. Require bedrock.amazonaws.com in target.application. Monitor logging deletion, guardrail deletion, discovery followed by inference, and logging changes followed by inference. Check [AWS logging coverage](https://docs.aws.amazon.com/bedrock/latest/userguide/logging-using-cloudtrail.html) for your runtime. The CLI rule detects an attempted deletion on the host even if no API call reaches AWS.
- **Vertex AI** uses [Cloud Audit Logs](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/gcp-cloudaudit) method names for model export, upload followed by deployment, repeated undeployment and discovery followed by inference. Enable Data Access logs for reads and inference. The discovery and logging rules draw on [Google Threat Intelligence research on LLMjacking](https://cloud.google.com/blog/topics/threat-intelligence/llmjacking-monetizing-compromised-cloud-models).
- **OpenAI** uses [audit event types](https://developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/audit_logs/methods/list) in [security_result.summary](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/openai-auditlog). Review API key bursts, account creation or limit changes followed by key creation, and repeated project removal. Verify principal.user.userid is populated. Session-based attribution may omit API actors. A limit change need not increase the limit.

## Replay before enabling

Compile in SecOps and use historical search or sanitized fixtures. The local checker only validates structure. Start in monitor mode and tune thresholds against expected use.

| Positive case | Negative control |
|---|---|
| Bedrock discovery then 50 distinct inference request IDs in 10 minutes | 49 IDs, different IP, or inference only before discovery |
| Vertex upload and deployment by one actor 10 minutes apart | Different actors or deployment after 31 minutes |
| Five OpenAI key creations within 10 minutes | Four creations plus a duplicate record with the same ID |
| 15 distinct matching artifact reads in 10 minutes | 15 reads of one artifact or a listed approved reader |
| 30 MQTT commands plus three outbound destinations | Ordinary outbound traffic without commands |
| New identity then approved sensitive action within 15 minutes | Sensitive action only before creation or ordinary login |
