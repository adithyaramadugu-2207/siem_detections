// Description: The filesystem utility requests a size change for an executable in user temporary storage.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Extending an image can conceal its original representation.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify file growth, unchanged executable sections and appended bytes and exclude installers.
// MITRE ATT&CK: T1027.001
// Enterprise visibility: Partial
// Related YARA-L rule: p2_temp_image_size_change

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)fsutil\.exe$/i
| CommandLine=/file\s+seteof/i
| CommandLine=/\\AppData\\Local\\Temp/i
| CommandLine=/\.exe\s+/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
