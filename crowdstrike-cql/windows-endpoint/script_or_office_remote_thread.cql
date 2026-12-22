// Description: Office or a script host creates a thread in a sensitive Windows process.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: This cross-process execution edge can indicate injected code running under another identity.
// Source: Sysmon 8 or EDR remote thread telemetry with both image names and host identity.
// Tuning: Check signed add-ins, debugging and accessibility tools. Scope exceptions by image pair and host.
// MITRE ATT&CK: T1055
// Enterprise visibility: Partial
// Related YARA-L rule: script_or_office_remote_thread

#event_simpleName=InjectedThread
| join(query={#event_simpleName=ProcessRollup2 | ImageFileName=/(^|\\)(winword|excel|mshta|wscript|cscript|powershell|pwsh)\.exe$/i | Injector := ImageFileName}, field=[cid,aid,ContextProcessId], key=[cid,aid,TargetProcessId], include=[Injector])
| join(query={#event_simpleName=ProcessRollup2 | ImageFileName=/(^|\\)(lsass|winlogon|services|svchost|explorer)\.exe$/i | Victim := ImageFileName}, field=[cid,aid,TargetProcessId], key=[cid,aid,TargetProcessId], include=[Victim])
| table([@timestamp, cid, aid, ComputerName, ContextProcessId, Injector, TargetProcessId, Victim])
