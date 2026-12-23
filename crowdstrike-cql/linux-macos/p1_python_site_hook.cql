// Description: A temporary file is copied into the Python site customization module.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Python can load this module during interpreter startup.
// Source: Unix process creation with host, full executable path and original arguments.
// Tuning: Exclude managed virtual environment builds and verify module contents.
// MITRE ATT&CK: T1546.018
// Enterprise visibility: Direct
// Related YARA-L rule: p1_python_site_hook

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)cp$/i
| CommandLine=/\s\/tmp\//i
| CommandLine=/\/site-packages\/sitecustomize\.py/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
