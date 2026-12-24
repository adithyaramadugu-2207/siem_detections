// Description: PowerShell combines downloaded data with bitmap bit extraction and dynamic execution.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Low bit extraction alongside execution can indicate a concealed command channel.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude image analysis labs and verify the downloaded bitmap and decoded instructions.
// MITRE ATT&CK: T1001.002
// Enterprise visibility: Partial
// Related YARA-L rule: p2_bitmap_channel_decode

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/System\.Drawing\.Bitmap/i
| CommandLine=/GetPixel/i
| CommandLine=/ -band 1/i
| CommandLine=/DownloadData/i
| CommandLine=/Invoke-Expression/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
