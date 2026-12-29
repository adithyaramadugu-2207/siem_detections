// Description: IIS worker writes or modifies a script or library in a SharePoint path.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1505.003
// Technique scope: Web Shell (Partial)
// Rule name: IIS worker writes or modifies a script or library in a SharePoint path
// Prerequisites: CrowdStrike Falcon LogScale | windows-endpoint | Windows file creation and modification with source process
// Related YARA-L rule: sharepoint_deserialization_toolpane_shell_or_webshell
// Scope: Validate parent context and expected administrative activity.
// Severity: CRITICAL
// Enterprise visibility: Partial
// Tuning: Exclude approved SharePoint deployments. Inspect the changed script or library.

#event_simpleName=/FileWritten$/
| TargetFileName=/(_layouts|Web ?Server ?Extensions|SharePoint).*\.(aspx|ashx|asmx|dll|ps1|asax)$/i
| join(query={#event_simpleName=ProcessRollup2 | ImageFileName=/\\w3wp\.exe$/i}, field=[cid,aid,ContextProcessId], key=[cid,aid,TargetProcessId], include=[ImageFileName])
| table([@timestamp, cid, aid, ComputerName, ImageFileName, TargetFileName])
