// Description: Outlook initiates outbound traffic on port 80, 139 or 445 outside RFC 1918 address ranges. Verify the protocol and authentication exchange before investigating a possible credential leak.
// CVE: CVE-2026-124194
// MITRE ATT&CK: Unmapped
// Technique scope: Context only (no Enterprise technique assigned)
// Rule name: Outlook initiates outbound traffic on port 80, 139 or 445 outside RFC 1918 address ranges
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Email security
// Event streams: NetworkConnectIP4, ProcessRollup2
// Query fields: ContextProcessId, TargetProcessId, aid, #event_simpleName, ImageFileName, RemotePort, RemoteAddressIP4, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: outlook_outbound_non_rfc1918_ports_80_139_445
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-124194
// Original tags: T1187, T1566
// Severity: HIGH
// Enterprise visibility: Context
// Scope: IPv4 only. Include Outlook process start in the join interval.

#event_simpleName=NetworkConnectIP4
| join(query={#event_simpleName=ProcessRollup2 | ImageFileName=/\\outlook\.exe$/i}, field=[cid,aid,ContextProcessId], key=[cid,aid,TargetProcessId], include=[ImageFileName,UserName])
| RemotePort=/^(445|139|80)$/
| RemoteAddressIP4=*
| RemoteAddressIP4!=/^(10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.|127\.|169\.254\.)/
| table([@timestamp, cid, ComputerName, UserName, ImageFileName, RemoteAddressIP4, RemotePort])
