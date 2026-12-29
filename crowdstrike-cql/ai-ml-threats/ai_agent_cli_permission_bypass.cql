// Description: Claude Code CLI launch requests bypass of permission prompts.
// CVE: No specific CVE mapped
// MITRE ATT&CK: Unmapped
// Technique scope: Context only (no Enterprise technique assigned)
// Rule name: Claude Code CLI launch requests bypass of permission prompts
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | AI and ML
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: claude_code_cli_launch_requests_bypass_of_permission_prompts
// Severity: MEDIUM
// Enterprise visibility: Context

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])claude(\.exe)?$/i
| CommandLine=/\s--dangerously-skip-permissions(\s|$)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
