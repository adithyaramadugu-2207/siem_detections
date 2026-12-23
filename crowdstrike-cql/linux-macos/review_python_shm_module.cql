// Description: Inline Python references a ctypes library load and a shared object under shared memory.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: A native module in shared memory can execute outside managed software locations.
// Source: Linux process creation with host, target image and arguments.
// Tuning: Review JIT tooling and build workers. Verify actual loaded library path and process mappings.
// MITRE ATT&CK: T1129
// Enterprise visibility: Partial
// Related YARA-L rule: review_python_shm_module

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)python3(\.[0-9]+)?$/i
| CommandLine=/\s+-c\s+/i
| CommandLine=/ctypes\.CDLL\(/i
| CommandLine=/\/dev\/shm\//i
| CommandLine=/\.so/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
