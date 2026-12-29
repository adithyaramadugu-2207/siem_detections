// Description: Claude Code CLI attempts to register a remote MCP server over HTTP or HTTPS.
// CVE: No specific CVE mapped
// MITRE ATT&CK: Unmapped
// Technique scope: Context only (no Enterprise technique assigned)
// Rule name: Claude Code CLI attempts to register a remote MCP server over HTTP or HTTPS
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | AI and ML
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: claude_code_cli_attempts_to_register_a_remote_mcp_server_over_http_or_https
// Severity: MEDIUM
// Enterprise visibility: Context

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])claude(\.exe)?$/i
| CommandLine=/\bmcp\s+add\s+.*https?:\/\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
