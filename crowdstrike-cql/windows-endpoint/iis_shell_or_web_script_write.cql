// Description: Flags IIS worker processes launching interpreters or writing scripts and libraries to web paths.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1505.003
// Technique scope: Web Shell (Partial)
// Rule name: IIS worker processes launching interpreters or writing scripts and libraries to web paths
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2, FileWritten
// Query fields: TargetFileName, #event_simpleName, ParentBaseFileName, ImageFileName, @timestamp, cid, aid, ComputerName, CommandLine
// Related YARA-L rule: iis_worker_processes_launching_interpreters_or_writing_scripts_and_libraries_to_web_paths
// Severity: HIGH
// Enterprise visibility: Partial

(#event_simpleName=ProcessRollup2 ParentBaseFileName=/^w3wp\.exe$/i ImageFileName=/(^|[\\\/])(cmd|powershell|pwsh|wscript|cscript|certutil|rundll32)\.exe$/i)
OR
(#event_simpleName=/FileWritten$/ ParentBaseFileName=/^w3wp\.exe$/i TargetFileName=/(_layouts|inetpub|WebServerExtensions).*\.(aspx|ashx|asmx|dll|ps1)$/i)
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine, TargetFileName])
