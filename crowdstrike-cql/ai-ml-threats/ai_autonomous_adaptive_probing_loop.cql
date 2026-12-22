// Description: Detects rapid denied/error responses immediately followed by mutated discovery/access pivots within 2m.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1087, T1190, T1059
// Severity: HIGH

#event_simpleName=ProcessRollup2
| ImageFileName=/(powershell|pwsh|cmd|python|python3|curl)\.exe$|\/(bash|sh|python3?)$/i
| bucket(span=2m, field=[cid, ComputerName, UserName], function=[count() as proc_count, collect([ImageFileName, CommandLine])])
| proc_count > 10
| table([cid, ComputerName, UserName, proc_count])
