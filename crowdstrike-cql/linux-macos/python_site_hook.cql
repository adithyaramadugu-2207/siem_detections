// Description: A temporary file is copied into the Python site customization module.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1546.018
// Technique scope: Python Startup Hooks (Direct)
// Rule name: Temporary file is copied into the Python site customization module
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Unix
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: temporary_file_is_copied_into_the_python_site_customization_module
// Severity: HIGH
// Rationale: Python can load this module during interpreter startup.
// Source: Unix process creation with host, full executable path and original arguments.
// Tuning: Exclude managed virtual environment builds and verify module contents.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)cp$/i
| CommandLine=/\s\/tmp\//i
| CommandLine=/\/site-packages\/sitecustomize\.py/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
