// Description: Office or Explorer launches a script host or utility with URL, HTA or encoded arguments. Investigate as partial evidence. Review login scripts and signed management tools. Check the parent document and child arguments.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1059
// Technique scope: Command and Scripting Interpreter (Partial)
// Rule name: Office or Explorer launches a script host or utility with URL, HTA or encoded arguments
// Severity: HIGH
// Enterprise visibility: Partial
// Prerequisites: Windows process creation with hostname, parent and child images and child command line.
// Related YARA-L rule: mshtml_office_explorer_spawning_mshta_script

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook|explorer)\.exe$/i
| ImageFileName=/(^|[\\\/])(mshta|powershell|pwsh|cmd|wscript|cscript|rundll32)\.exe$/i
| CommandLine=/https?:\/\/|\.hta\b|javascript:|vbscript:|(^|\s)-(enc|encodedcommand)(\s|:|$)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
