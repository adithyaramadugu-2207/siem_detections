// Fortinet cw_acd RCE (CVE-2025-25249) - Management Host / CAPWAP & C2 Hunt
#event_simpleName=NetworkConnectIP4
| RemotePort=/^(5246|5247)$/ OR (ImageFileName=/(curl|wget|python|powershell|cmd)/i AND RemotePort!=/^(80|443)$/)
| table([@timestamp, cid, ComputerName, UserName, ImageFileName, RemoteAddressIP4, RemotePort])
