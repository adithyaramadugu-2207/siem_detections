// Description: Windows Explorer initiates SMB outside private and local IPv4 ranges. Investigate as partial evidence. Check approved hosted SMB shares and look for NTLM authentication. A connection alone cannot establish credential disclosure.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1187
// Technique scope: Forced Authentication (Partial)
// Rule name: Windows Explorer initiates SMB outside private and local IPv4 ranges
// Severity: HIGH
// Enterprise visibility: Partial
// Prerequisites: Windows outbound IPv4 socket events with initiating process, hostname, destination IP and port. Include the initiating ProcessRollup2 in the search period.
// Related YARA-L rule: windows_shell_explorer_external_smb_coercion

#event_simpleName=NetworkConnectIP4
| RemotePort=/^(445|139)$/
| RemoteAddressIP4=*
| RemoteAddressIP4!=/^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|127\.|169\.254\.)/
| join(query={#event_simpleName=ProcessRollup2 | ImageFileName=/(^|[\\\/])explorer\.exe$/i}, field=[cid,aid,ContextProcessId], key=[cid,aid,TargetProcessId], include=[ImageFileName,UserName])
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, RemoteAddressIP4, RemotePort])
