// SonicWall SMA 1000 REST API Auth Bypass (CVE-2026-152654) - Post-VPN Lateral Hunt
#event_simpleName=NetworkConnectIP4
| RemotePort=/^(22|3389|445|5985|5986)$/
| ImageFileName=/(mstsc|powershell|cmd|ssh|psexec)\.exe$/i
| table([@timestamp, cid, ComputerName, UserName, ImageFileName, RemoteAddressIP4, RemotePort])
