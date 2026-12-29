// Description: A one-time scheduler reads a temporary job file for immediate or relative execution.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1053.002
// Technique scope: At (Direct)
// Rule name: One-time scheduler reads a temporary job file for immediate or relative execution
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Unix
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: one_time_scheduler_reads_a_temporary_job_file_for_immediate_or_relative_execution
// Severity: MEDIUM
// Rationale: Staged scripts can execute outside the original interactive session.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Review batch automation and confirm the scheduler accepted the job.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)at$/i
| CommandLine=/\s-f\s+\/tmp\//i
| CommandLine=/\s+now/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
