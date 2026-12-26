// Description: Bash arguments contain curl, HTTPS, append redirection and a .bashrc reference. Check whether the startup file changed and inspect its contents.
// CVE: No specific CVE mapped
// Rule name: Bash arguments contain curl, HTTPS, append redirection and a .bashrc reference
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Unix
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: bash_command_references_a_remote_download_and_appends_to_a_bash_startup_file
// Severity: HIGH
// Rationale: A profile change can persist code across interactive sessions.
// Source: Unix process creation with host, full executable path and original arguments.
// Tuning: Inspect the resulting file and verify developer bootstrap scripts.
// MITRE ATT&CK: T1546.004
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)bash$/i
| CommandLine=/\s+-c\s+/i
| CommandLine=/curl\s+/i
| CommandLine=/https:\/\//i
| CommandLine=/>>/i
| CommandLine=/\.bashrc/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
