// Description: FFmpeg references a video device and temporary storage.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: A camera stream may be recorded outside approved applications.
// Source: linux process creation with host, target image and arguments.
// Tuning: Verify input direction and exclude camera testing.
// MITRE ATT&CK: T1125
// Enterprise visibility: Partial
// Related YARA-L rule: p2_linux_temp_video

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)ffmpeg$/i
| CommandLine=/\s+-f\s+v4l2\s+/i
| CommandLine=/\/dev\/video/i
| CommandLine=/\/tmp\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
