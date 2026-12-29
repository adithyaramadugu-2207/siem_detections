// Description: Flags programs running from temporary directories or commands containing reverse shell indicators.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1059.004
// Technique scope: Unix Shell (Partial)
// Rule name: Programs running from temporary directories or commands containing reverse shell indicators
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: programs_running_from_temporary_directories_or_commands_containing_reverse_shell_indicators
// Severity: HIGH
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | (ImageFileName=/^\/(tmp|dev\/shm|var\/tmp)\//i OR CommandLine=/(bash\s+-i|\/dev\/tcp\/|nc\s+-e|python.*pty\.spawn)/i) | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
