// Non-Browser Process Accessing Chromium/Edge Credential or Cookie Stores
#event_simpleName=/(FileWritten|ProcessRollup2)/
| ImageFileName!=/(chrome|msedge|firefox|brave)\.exe$/i
| (TargetFileName=/\\User Data\\.*(Login Data|Cookies|Local State|Web Data)$/i OR CommandLine=/(Login Data|Local State|\\User Data\\.*Cookies)/i)
| table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine, TargetFileName])
