// Description: Steghide requests embedding a file in a carrier with temporary storage involved.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Content can be concealed inside a benign-looking media file.
// Source: linux process creation with host, target image and arguments.
// Tuning: Review forensic training activity and verify carrier creation without projecting command arguments.
// MITRE ATT&CK: T1027.003
// Enterprise visibility: Direct
// Related YARA-L rule: p2_temp_stego_embed

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)steghide$/i
| CommandLine=/\s+embed\s+/i
| CommandLine=/\s+-cf\s+/i
| CommandLine=/\s+-ef\s+/i
| CommandLine=/\/tmp\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
