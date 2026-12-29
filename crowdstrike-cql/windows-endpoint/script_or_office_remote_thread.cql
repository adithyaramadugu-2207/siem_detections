// Description: Office or a script host creates a thread in a sensitive Windows process.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1055
// Technique scope: Process Injection (Partial)
// Rule name: Office or a script host creates a thread in a sensitive Windows process
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: InjectedThread, ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, cid, aid, ContextProcessId, TargetProcessId, @timestamp, ComputerName
// Related YARA-L rule: office_or_a_script_host_creates_a_thread_in_a_sensitive_windows_process
// Severity: HIGH
// Rationale: This cross-process execution edge can indicate injected code running under another identity.
// Source: Sysmon 8 or EDR remote thread telemetry with both image names and host identity.
// Tuning: Check signed add-ins, debugging and accessibility tools. Scope exceptions by image pair and host.
// Enterprise visibility: Partial

#event_simpleName=InjectedThread
| join(query={#event_simpleName=ProcessRollup2 | ImageFileName=/(^|\\)(winword|excel|mshta|wscript|cscript|powershell|pwsh)\.exe$/i | Injector := ImageFileName}, field=[cid,aid,ContextProcessId], key=[cid,aid,TargetProcessId], include=[Injector])
| join(query={#event_simpleName=ProcessRollup2 | ImageFileName=/(^|\\)(lsass|winlogon|services|svchost|explorer)\.exe$/i | Victim := ImageFileName}, field=[cid,aid,TargetProcessId], key=[cid,aid,TargetProcessId], include=[Victim])
| table([@timestamp, cid, aid, ComputerName, ContextProcessId, Injector, TargetProcessId, Victim])
