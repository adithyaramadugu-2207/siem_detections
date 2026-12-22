// Unauthorized Tunneling Tooling (Chisel/Ligolo/Plink/Ngrok) (T1572, T1090)
#event_simpleName=ProcessRollup2 | ImageFileName=/(chisel|ligolo|plink|ngrok|frpc)(\.exe)?$/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
