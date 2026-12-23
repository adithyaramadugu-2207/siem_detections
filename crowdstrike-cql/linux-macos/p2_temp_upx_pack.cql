// Description: UPX requests high compression on a temporary path.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Packing can obscure executable structure outside the release pipeline.
// Source: linux process creation with host, target image and arguments.
// Tuning: Exclude verified build tooling and confirm the output is a packed executable.
// MITRE ATT&CK: T1027.002
// Enterprise visibility: Direct
// Related YARA-L rule: p2_temp_upx_pack

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)upx$/i
| CommandLine=/--best/i
| CommandLine=/\/tmp\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
