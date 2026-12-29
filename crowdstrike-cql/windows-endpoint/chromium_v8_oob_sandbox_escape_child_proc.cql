// Description: Chromium browser launches a shell, script host or transfer utility. Investigate as partial evidence. Verify browser automation, developer tooling and registered application handlers.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1203
// Technique scope: Exploitation for Client Execution (Partial)
// Rule name: Chromium browser launches a shell, script host or transfer utility
// Severity: HIGH
// Enterprise visibility: Partial
// Prerequisites: Process creation with hostname, child and parent image paths and child arguments.
// Related YARA-L rule: chromium_v8_oob_sandbox_escape_child_proc

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(chrome\.exe|msedge\.exe|brave\.exe|chrome|msedge|brave)$/i
| ImageFileName=/(^|[\\\/])(cmd\.exe|powershell\.exe|pwsh\.exe|mshta\.exe|rundll32\.exe|wscript\.exe|sh|bash|curl)$/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
