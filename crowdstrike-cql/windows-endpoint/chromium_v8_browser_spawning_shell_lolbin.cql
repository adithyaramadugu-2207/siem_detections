// Description: Detects Chromium-based browsers spawning command/script interpreters or LOLBins indicative of post-exploit sandbox escape (CVE-2026-85046).
// CVE: CVE-2026-85046
// Rule name: Chromium-based browsers spawning command/script interpreters or LOLBins
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ParentBaseFileName, ImageFileName, @timestamp, cid, ComputerName, UserName, CommandLine
// Related YARA-L rule: chromium_based_browsers_spawning_command_script_interpreters_or_lolbins
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-85046
// MITRE ATT&CK: T1203
// Enterprise visibility: Partial
// Severity: CRITICAL

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(chrome|msedge|brave)(\.exe)?$/i
| ImageFileName=/(cmd\.exe|powershell\.exe|pwsh\.exe|mshta\.exe|rundll32\.exe|wscript\.exe|sh|bash|curl)$/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
