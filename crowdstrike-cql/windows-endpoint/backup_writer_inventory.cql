// Description: Office requests Volume Shadow Copy writer inventory.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1518.002
// Technique scope: Backup Software Discovery (Partial)
// Rule name: Office requests Volume Shadow Copy writer inventory
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_requests_volume_shadow_copy_writer_inventory
// Severity: LOW
// Rationale: Registered writers may reveal backup components.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Confirm observed writers and approved backup diagnostics.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)vssadmin\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+list\s+writers/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
