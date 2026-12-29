// Description: FFmpeg references a video device and temporary storage.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1125
// Technique scope: Video Capture (Partial)
// Rule name: FFmpeg references a video device and temporary storage
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: ffmpeg_references_a_video_device_and_temporary_storage
// Severity: MEDIUM
// Rationale: A camera stream may be recorded outside approved applications.
// Source: Linux process creation with host, target image and arguments.
// Tuning: Verify input direction and exclude camera testing.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)ffmpeg$/i
| CommandLine=/\s+-f\s+v4l2\s+/i
| CommandLine=/\/dev\/video/i
| CommandLine=/\/tmp\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
