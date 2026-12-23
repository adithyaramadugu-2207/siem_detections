// Description: A Kerberos file cache is copied from temporary storage to shared memory.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: The staged cache can contain reusable tickets.
// Source: Unix process creation with host, full executable path and original arguments.
// Tuning: Check approved credential migration and compare file and process owners.
// MITRE ATT&CK: T1558.005
// Enterprise visibility: Partial
// Related YARA-L rule: p1_kerberos_cache_copy

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)cp$/i
| CommandLine=/\s\/tmp\/krb5cc_/i
| CommandLine=/\s\/dev\/shm\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
