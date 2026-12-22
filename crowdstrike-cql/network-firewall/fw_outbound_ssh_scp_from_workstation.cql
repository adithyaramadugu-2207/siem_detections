// Outbound SSH/SFTP (Port 22) From Non-IT Workstation (T1021.004, T1048)
#event_simpleName=NetworkConnectIP4 | RemotePort=22 | ImageFileName=/(ssh|scp|sftp|putty|pscp)\.exe$/i | table([@timestamp, cid, ComputerName, UserName, ImageFileName, RemoteAddressIP4])
