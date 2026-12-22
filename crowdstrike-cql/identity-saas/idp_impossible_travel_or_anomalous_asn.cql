// General: Endpoint Hunt for VPN / Tunneling Clients Used to Mask Location
#event_simpleName=ProcessRollup2
| ImageFileName=/(openvpn|wireguard|tailscale|ngrok|cloudflared|tor)\.exe$/i
| table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
