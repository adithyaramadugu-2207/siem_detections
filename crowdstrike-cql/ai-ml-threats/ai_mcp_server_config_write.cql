// Description: A monitored MCP configuration file was created or modified.
// CVE: No specific CVE mapped
// Rule name: Monitored MCP configuration file was created or modified
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | AI and ML
// Event streams: /FileWritten$/
// Query fields: #event_simpleName, TargetFileName, @timestamp, cid, aid, ComputerName, ContextProcessId
// Related YARA-L rule: monitored_mcp_configuration_file_was_created_or_modified
// Severity: MEDIUM
// MITRE ATT&CK: Unmapped
// Enterprise visibility: Context

#event_simpleName=/FileWritten$/
| TargetFileName=/(^|[\\\/])(\.mcp\.json|\.vscode[\\\/]mcp\.json|\.cursor[\\\/]mcp\.json|claude_desktop_config\.json)$/i
| table([@timestamp, cid, aid, ComputerName, TargetFileName, ContextProcessId])
