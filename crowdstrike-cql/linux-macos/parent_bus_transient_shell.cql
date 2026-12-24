// Description: A D-Bus transient unit request references a shell.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: A system manager IPC call can launch a shell outside the original process tree. Success remains unverified.
// MITRE ATT&CK: T1559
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
