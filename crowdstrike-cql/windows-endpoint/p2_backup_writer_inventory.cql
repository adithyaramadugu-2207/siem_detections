// Description: Office requests Volume Shadow Copy writer inventory.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Registered writers may reveal backup components.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Confirm observed writers and approved backup diagnostics.
// MITRE ATT&CK: T1518.002
// Enterprise visibility: Partial
// Related YARA-L rule: p2_backup_writer_inventory

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)vssadmin\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+list\s+writers/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
