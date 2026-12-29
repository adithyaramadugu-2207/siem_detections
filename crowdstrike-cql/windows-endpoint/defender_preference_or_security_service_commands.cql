// Description: Command line references Defender preferences or endpoint protection service control. Verify the resulting state and review the initiating process and user.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1685
// Technique scope: Disable or Modify Tools (Partial)
// Rule name: Command line references Defender preferences or endpoint protection service control
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, CommandLine, @timestamp, cid, ComputerName, UserName, ImageFileName
// Related YARA-L rule: defender_preference_or_security_service_commands
// Severity: CRITICAL
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | CommandLine=/(DisableRealtimeMonitoring|ExclusionPath|sc\s+(stop|delete)\s+(WinDefend|Sense))/i | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
