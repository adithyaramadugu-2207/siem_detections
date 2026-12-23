// Description: A one-time scheduler reads a temporary job file for immediate or relative execution.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Staged scripts can execute outside the original interactive session.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Review batch automation and confirm the scheduler accepted the job.
// MITRE ATT&CK: T1053.002
// Enterprise visibility: Direct
// Related YARA-L rule: priority_at_temp_job

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)at$/i
| CommandLine=/\s-f\s+\/tmp\//i
| CommandLine=/\s+now/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
