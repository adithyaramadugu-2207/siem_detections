// Description: A copy references temporary storage and a macOS resource fork.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Alternate file content can escape normal inspection.
// Source: macos process creation with host, target image and arguments.
// Tuning: Check copy direction and legacy packaging tools.
// MITRE ATT&CK: T1564.009
// Enterprise visibility: Partial
// Related YARA-L rule: p2_temporary_resource_fork

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)cp$/i
| CommandLine=/\/tmp\//i
| CommandLine=/\/\.\.namedfork\/rsrc/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
