// Description: AWS CLI requests deletion of Bedrock logging or a guardrail.
// CVE: No specific CVE mapped
// Severity: HIGH
// Related YARA-L rule: ai_cli_bedrock_logging_or_guardrail_delete

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])aws(\.exe)?$/i
| CommandLine=/\bbedrock\s+delete-(model-invocation-logging-configuration|guardrail)\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, CommandLine])
