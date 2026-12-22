# AI and ML detection audit

The 23 SecOps rules include 20 SIEM-only correlations or API detections and three with endpoint hunts. Names of existing SecOps rules remain stable for deployments. Automation speed, authentication events and industrial activity cannot identify an AI operator. Treat generic rules as supporting evidence. A recorded API request can fail. Inspect the response, affected resource and authorization before declaring impact.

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
