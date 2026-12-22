// Description: Detects interactive non-service user accounts executing high-velocity multi-step CLI/API actions.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1059, T1078
// Severity: HIGH

#event_simpleName=ProcessRollup2
| UserName!=/(svc|service|system|local service|network service)/i
| bucket(span=10s, field=[cid, ComputerName, UserName], function=[count() as burst_count])
| burst_count >= 8
| table([cid, ComputerName, UserName, proc_count])
