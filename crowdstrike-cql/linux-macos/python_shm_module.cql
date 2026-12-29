// Description: Inline Python references a ctypes library load and a shared object under shared memory.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1129
// Technique scope: Shared Modules (Partial)
// Rule name: Inline Python references a ctypes library load and a shared object under shared memory
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: inline_python_references_a_ctypes_library_load_and_a_shared_object_under_shared_memory
// Severity: MEDIUM
// Rationale: A native module in shared memory can execute outside managed software locations.
// Source: Linux process creation with host, target image and arguments.
// Tuning: Review JIT tooling and build workers. Verify actual loaded library path and process mappings.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)python3(\.[0-9]+)?$/i
| CommandLine=/\s+-c\s+/i
| CommandLine=/ctypes\.CDLL\(/i
| CommandLine=/\/dev\/shm\//i
| CommandLine=/\.so/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
