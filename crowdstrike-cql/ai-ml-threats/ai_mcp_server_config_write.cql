// Description: A monitored MCP configuration file was created or modified.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Related YARA-L rule: ai_mcp_server_config_write
// MITRE ATT&CK: Unmapped
// Enterprise visibility: Context

#event_simpleName=/FileWritten$/
| TargetFileName=/(^|[\\\/])(\.mcp\.json|\.vscode[\\\/]mcp\.json|\.cursor[\\\/]mcp\.json|claude_desktop_config\.json)$/i
| table([@timestamp, cid, aid, ComputerName, TargetFileName, ContextProcessId])
