// Description: Claude Code CLI attempts to register a remote MCP server over HTTP or HTTPS.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Related YARA-L rule: ai_mcp_remote_server_registration
// MITRE ATT&CK: Unmapped
// Enterprise visibility: Context

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])claude(\.exe)?$/i
| CommandLine=/\bmcp\s+add\s+.*https?:\/\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
