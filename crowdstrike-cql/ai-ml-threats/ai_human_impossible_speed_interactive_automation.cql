// Description: AI service CLI launches. Investigate 20 or more by one user on one host within a minute.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1059.009
// Technique scope: Cloud API (Partial)
// Rule name: At least 20 AI service CLI launches by one user on one host in a minute
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | AI and ML
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, cid, aid, UserName
// Related YARA-L rule: at_least_20_ai_service_cli_launches_by_one_user_on_one_host_in_a_minute
// Severity: MEDIUM
// Enterprise visibility: Partial
// Scope: Count at least 20 matching launches per host and user in one minute.
// Correlation required: at least 20 matching events on one endpoint for the same account within 1m.
// Use bounded searches below the sort limit and overlap batches by the full window.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])(aws|gcloud|az)(\.exe|\.cmd)?$/i
| CommandLine=/\b(bedrock|bedrock-runtime|aiplatform|cognitiveservices)\b/i
| UserName=/.+/
| sort(@timestamp, order=asc, limit=max)
| groupBy([cid, aid, UserName], function=slidingTimeWindow([count(as=hits), max(@timestamp, as=window_end)], span=1m), limit=max)
| hits >= 20
| table([window_end, cid, aid, UserName, hits])
