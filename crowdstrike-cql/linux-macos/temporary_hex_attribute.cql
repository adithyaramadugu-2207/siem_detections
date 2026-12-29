// Description: A hex attribute write targets Finder metadata in temporary storage.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1564.014
// Technique scope: Extended Attributes (Partial)
// Rule name: Hex attribute write targets Finder metadata in temporary storage
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux or macOS
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: hex_attribute_write_targets_finder_metadata_in_temporary_storage
// Severity: MEDIUM
// Rationale: Metadata changes can conceal files in Finder.
// Source: macos process creation with host, target image and arguments.
// Tuning: Verify the invisible bit and exclude packaging utilities.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)xattr$/i
| CommandLine=/\s+-wx\s+/i
| CommandLine=/\/tmp\//i
| CommandLine=/com\.apple\.FinderInfo/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
