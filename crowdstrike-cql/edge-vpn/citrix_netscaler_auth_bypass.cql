// Citrix NetScaler Auth Bypass (CVE-2026-19490) - Post-VPN Lateral / Remote Exec Hunt
#event_simpleName=NetworkConnectIP4
| RemoteAddressIP4=/^(10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.)/
| RemotePort=/^(22|3389|445|5985|5986)$/
| ImageFileName=/(mstsc|powershell|cmd|ssh|psexec)\.exe$/i
| table([@timestamp, cid, ComputerName, UserName, ImageFileName, RemoteAddressIP4, RemotePort])
