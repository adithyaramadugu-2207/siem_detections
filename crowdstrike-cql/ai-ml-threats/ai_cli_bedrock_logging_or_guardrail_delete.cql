// Description: AWS CLI requests deletion of Bedrock logging or a guardrail.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1685, T1685.002
// Technique scope: Disable or Modify Tools | Disable or Modify Cloud Log (Partial)
// Rule name: AWS CLI command requests deletion of Bedrock invocation logging or a guardrail
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | AI and ML
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName
// Related YARA-L rule: aws_cli_command_requests_deletion_of_bedrock_invocation_logging_or_a_guardrail
// Severity: HIGH
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])aws(\.exe)?$/i
| CommandLine=/\bbedrock\s+delete-(model-invocation-logging-configuration|guardrail)\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, CommandLine])
