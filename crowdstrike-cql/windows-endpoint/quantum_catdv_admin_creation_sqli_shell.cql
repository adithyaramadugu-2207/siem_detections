// Description: CatDV service launches a shell or transfer utility. Investigate as partial evidence. Verify sanctioned media processing scripts and scheduled CatDV worker tasks.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1059
// Technique scope: Command and Scripting Interpreter (Partial)
// Rule name: CatDV service launches a shell or transfer utility
// Severity: HIGH
// Enterprise visibility: Partial
// Prerequisites: Process creation with hostname, child and parent image paths and child arguments. Capture the parent command line for Java service attribution.
// Related YARA-L rule: quantum_catdv_admin_creation_sqli_shell

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(catdv|catdv\.exe|java|java\.exe)$/i
| ImageFileName=/(^|[\\\/])(sh|bash|cmd\.exe|powershell\.exe|pwsh\.exe|curl|wget)$/i
| (ParentBaseFileName=/^(catdv|catdv\.exe)$/i OR ParentCommandLine=/catdv/i OR CommandLine=/catdv/i)
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
