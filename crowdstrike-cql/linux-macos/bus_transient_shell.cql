// Description: A D-Bus transient unit request references a shell.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1559
// Technique scope: Inter-Process Communication (Partial)
// Rule name: D-Bus transient unit request references a shell
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, event_platform, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, TargetProcessId
// Related YARA-L rule: d_bus_transient_unit_request_references_a_shell
// Severity: MEDIUM
// Rationale: A system manager IPC call can launch a shell outside the original process tree. Success remains unverified.
// Enterprise visibility: Partial
// Kill chain: Exploitation
// Data: Linux process launches with command line and parent image.
// False positives and tuning: Exclude approved orchestration and verify the bus reply and unit journal.
// Reference: https://attack.mitre.org/techniques/T1559/

#event_simpleName=ProcessRollup2 event_platform=Lin
| ImageFileName=/(^|\/)busctl$/i
| CommandLine=/ call /i
| CommandLine=/org\.freedesktop\.systemd1\.Manager/i
| CommandLine=/StartTransientUnit/i
| CommandLine=/\/bin\/sh/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
