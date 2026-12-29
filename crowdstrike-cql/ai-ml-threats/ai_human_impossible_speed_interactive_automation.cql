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

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])(aws|gcloud|az)(\.exe|\.cmd)?$/i
| CommandLine=/\b(bedrock|bedrock-runtime|aiplatform|cognitiveservices)\b/i
| bucket(span=1m, field=[cid, aid, UserName], function=count(as=burst_count))
| burst_count >= 20
| table([_bucket, cid, aid, UserName, burst_count])
