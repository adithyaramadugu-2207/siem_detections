// Description: Flags an IIS worker launching a shell, scripting tool or signed utility.
// CVE: No specific CVE mapped
// Rule name: IIS worker processes launching interpreters or writing scripts and libraries to web paths
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ParentBaseFileName, ImageFileName, @timestamp, cid, aid, ComputerName, CommandLine
// Related YARA-L rule: iis_worker_processes_launching_interpreters_or_writing_scripts_and_libraries_to_web_paths
// Severity: HIGH
// MITRE ATT&CK: T1059
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | ParentBaseFileName=/^w3wp\.exe$/i | ImageFileName=/(cmd|powershell|pwsh|wscript|cscript|certutil|rundll32)\.exe$/i | table([@timestamp, cid, aid, ComputerName, ImageFileName, CommandLine])
