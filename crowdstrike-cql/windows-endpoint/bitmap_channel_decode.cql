// Description: PowerShell combines downloaded data with bitmap bit extraction and dynamic execution.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1001.002
// Technique scope: Steganography (Partial)
// Rule name: PowerShell combines downloaded data with bitmap bit extraction and dynamic execution
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_combines_downloaded_data_with_bitmap_bit_extraction_and_dynamic_execution
// Severity: HIGH
// Rationale: Low bit extraction alongside execution can indicate a concealed command channel.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude image analysis labs and verify the downloaded bitmap and decoded instructions.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/System\.Drawing\.Bitmap/i
| CommandLine=/GetPixel/i
| CommandLine=/ -band 1/i
| CommandLine=/DownloadData/i
| CommandLine=/Invoke-Expression/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
