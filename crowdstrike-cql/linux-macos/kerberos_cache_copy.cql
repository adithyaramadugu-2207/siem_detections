// Description: A Kerberos file cache is copied from temporary storage to shared memory.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1558.005
// Technique scope: Ccache Files (Partial)
// Rule name: Kerberos file cache is copied from temporary storage to shared memory
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Unix
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: kerberos_file_cache_is_copied_from_temporary_storage_to_shared_memory
// Severity: HIGH
// Rationale: The staged cache can contain reusable tickets.
// Source: Unix process creation with host, full executable path and original arguments.
// Tuning: Check approved credential migration and compare file and process owners.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)cp$/i
| CommandLine=/\s\/tmp\/krb5cc_/i
| CommandLine=/\s\/dev\/shm\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
