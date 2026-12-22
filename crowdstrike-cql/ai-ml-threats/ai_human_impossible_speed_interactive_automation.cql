// Description: AI service CLI launches. Investigate 20 or more by one user on one host within a minute.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Related YARA-L rule: ai_human_impossible_speed_interactive_automation
// MITRE ATT&CK: T1059.009
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])(aws|gcloud|az)(\.exe|\.cmd)?$/i
| CommandLine=/\b(bedrock|bedrock-runtime|aiplatform|cognitiveservices)\b/i
| bucket(span=1m, field=[cid, aid, UserName], function=count(as=burst_count))
| burst_count >= 20
| table([_bucket, cid, aid, UserName, burst_count])
