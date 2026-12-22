// Description: Claude Code CLI launch requests bypass of permission prompts.
// CVE: No specific CVE mapped
// Severity: HIGH
// Related YARA-L rule: ai_agent_cli_permission_bypass
// MITRE ATT&CK: Unmapped
// Enterprise visibility: Context

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])claude(\.exe)?$/i
| CommandLine=/\s--dangerously-skip-permissions(\s|$)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
