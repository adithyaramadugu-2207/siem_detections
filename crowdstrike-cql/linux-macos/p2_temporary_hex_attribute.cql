// Description: A hex attribute write targets Finder metadata in temporary storage.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Metadata changes can conceal files in Finder.
// Source: macos process creation with host, target image and arguments.
// Tuning: Verify the invisible bit and exclude packaging utilities.
// MITRE ATT&CK: T1564.014
// Enterprise visibility: Partial
// Related YARA-L rule: p2_temporary_hex_attribute

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)xattr$/i
| CommandLine=/\s+-wx\s+/i
| CommandLine=/\/tmp\//i
| CommandLine=/com\.apple\.FinderInfo/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
