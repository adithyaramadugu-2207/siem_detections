// Description: Detects explorer.exe initiating outbound SMB (445/139) connections to external IPs for NTLMv2 coercion (CVE-2026-32202).
// CVE: CVE-2026-32202
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-32202
// MITRE ATT&CK: T1187, T1211
// Severity: CRITICAL

#event_simpleName=NetworkConnectIP4
| ImageFileName=/explorer\.exe$/i
| RemotePort=/^(445|139)$/
| RemoteAddressIP4!=/^(10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.|127\.)/
| table([@timestamp, cid, ComputerName, UserName, ImageFileName, RemoteAddressIP4, RemotePort])
