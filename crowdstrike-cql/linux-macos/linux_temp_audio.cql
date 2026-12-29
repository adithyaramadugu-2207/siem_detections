// Description: Audio recording specifies a duration and temporary WAV file.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1123
// Technique scope: Audio Capture (Direct)
// Rule name: Audio recording specifies a duration and temporary WAV file
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: audio_recording_specifies_a_duration_and_temporary_wav_file
// Severity: MEDIUM
// Rationale: Unattended audio recording can disclose private conversations.
// Source: Linux process creation with host, target image and arguments.
// Tuning: Check audio test jobs and device access.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)arecord$/i
| CommandLine=/\s+-d\s+/i
| CommandLine=/\/tmp\//i
| CommandLine=/\.wav/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
