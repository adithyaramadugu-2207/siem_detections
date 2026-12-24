// Resource Dev: Endpoint Tool Acquisition From Public Raw Git/Paste URLs (T1588.002)
#event_simpleName=ProcessRollup2
| ImageFileName=/(git|curl|wget|powershell|pwsh|certutil)(\.exe)?$/i
| CommandLine=/(raw\.githubusercontent\.com|gist\.githubusercontent\.com|pastebin\.com\/raw|github\.com\/.*\/releases\/download)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
