// IdP Logins From Multiple Distinct Countries in 30m (T1078)
#event_simpleName=ProcessRollup2 | ImageFileName=/(openvpn|wireguard|tailscale|ngrok|tor)\.exe$/i | table([@timestamp, cid, ComputerName, UserName, ImageFileName])
