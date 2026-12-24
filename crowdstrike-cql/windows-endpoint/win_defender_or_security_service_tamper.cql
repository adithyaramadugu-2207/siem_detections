// Description: Flags Defender exclusion changes or commands targeting endpoint protection services.
// CVE: No specific CVE mapped
// Rule name: Defender exclusion changes or commands targeting endpoint protection services
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, CommandLine, @timestamp, cid, ComputerName, UserName, ImageFileName
// Related YARA-L rule: defender_exclusion_changes_or_commands_targeting_endpoint_protection_services
// Severity: CRITICAL
// MITRE ATT&CK: T1685
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | CommandLine=/(DisableRealtimeMonitoring|ExclusionPath|sc\s+(stop|delete)\s+(WinDefend|Sense))/i | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
