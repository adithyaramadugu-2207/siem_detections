// Description: Flags Defender exclusion changes or commands targeting endpoint protection services.
// CVE: No specific CVE mapped
// Severity: CRITICAL
// Related YARA-L rule: win_defender_or_security_service_tamper
// MITRE ATT&CK: T1685
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | CommandLine=/(DisableRealtimeMonitoring|ExclusionPath|sc\s+(stop|delete)\s+(WinDefend|Sense))/i | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
