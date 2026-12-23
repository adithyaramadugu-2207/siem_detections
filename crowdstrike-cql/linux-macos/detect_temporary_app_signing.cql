// Description: Code signing utility requests replacement of an application signature in temporary storage using a Developer ID.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Unexpected signing can give a staged application a trusted identity.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Exclude approved build workers and verify the resulting certificate and artifact digest.
// MITRE ATT&CK: T1553.002
// Enterprise visibility: Partial
// Related YARA-L rule: detect_temporary_app_signing

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)codesign$/i
| CommandLine=/--force/i
| CommandLine=/--sign/i
| CommandLine=/Developer\s+ID\s+Application:/i
| CommandLine=/\/tmp\/[^"]*\.app(\s|"|$)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
