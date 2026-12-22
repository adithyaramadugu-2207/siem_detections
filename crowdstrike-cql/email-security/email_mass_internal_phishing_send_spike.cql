// High-Volume Outbound/Internal Email Spike From Single User (T1534)
#event_simpleName=NetworkConnectIP4 | RemotePort=/^(25|465|587)$/ | ImageFileName!=/^(outlook|thunderbird)\.exe$/i | table([@timestamp, cid, ComputerName, ImageFileName, RemoteAddressIP4])
