// Description: Bash command references a remote download and appends to a Bash startup file.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A profile change can persist code across interactive sessions.
// Source: Unix process creation with host, full executable path and original arguments.
// Tuning: Inspect the resulting file and verify developer bootstrap scripts.
// MITRE ATT&CK: T1546.004
// Enterprise visibility: Partial
// Related YARA-L rule: gap_bashrc_fetch_append

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)bash$/i
| CommandLine=/\s+-c\s+/i
| CommandLine=/curl\s+/i
| CommandLine=/https:\/\//i
| CommandLine=/>>/i
| CommandLine=/\.bashrc/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
