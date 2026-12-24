// Description: A volume utility references a hidden container in temporary storage.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: A concealed volume can hide staged artifacts.
// Source: Linux process creation with full image path, host and command line.
// Tuning: Exclude authorized forensic mounts and verify the resulting device mapping.
// MITRE ATT&CK: T1564.005
// Enterprise visibility: Partial
// Related YARA-L rule: p2_hidden_volume_open

#event_simpleName=ProcessRollup2 event_platform=Lin
| ImageFileName=/(^|[\\\/])cryptsetup$/i
| CommandLine=/open/i
| CommandLine=/--type tcrypt/i
| CommandLine=/--tcrypt-hidden/i
| CommandLine=/\/tmp\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
