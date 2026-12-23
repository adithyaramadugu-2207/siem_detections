// Description: Audio recording specifies a duration and temporary WAV file.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Unattended audio recording can disclose private conversations.
// Source: linux process creation with host, target image and arguments.
// Tuning: Check audio test jobs and device access.
// MITRE ATT&CK: T1123
// Enterprise visibility: Direct
// Related YARA-L rule: p2_linux_temp_audio

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)arecord$/i
| CommandLine=/\s+-d\s+/i
| CommandLine=/\/tmp\//i
| CommandLine=/\.wav/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
