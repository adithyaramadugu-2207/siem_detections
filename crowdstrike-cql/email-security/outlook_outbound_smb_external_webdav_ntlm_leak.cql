// Description: Detects OUTLOOK.EXE initiating outbound SMB (445/139) or suspicious external WebDAV connections for Net-NTLMv2 capture (CVE-2026-124194).
// CVE: CVE-2026-124194
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-124194
// Original tags: T1187, T1566
// Severity: CRITICAL
// MITRE ATT&CK: Unmapped
// Enterprise visibility: Context

#event_simpleName=NetworkConnectIP4
| ImageFileName=/outlook\.exe$/i
| RemotePort=/^(445|139|80)$/
| RemoteAddressIP4!=/^(10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.|127\.)/
| table([@timestamp, cid, ComputerName, UserName, ImageFileName, RemoteAddressIP4, RemotePort])
