// Description: Movable Type web process starts a shell or download tool.
// CVE: No specific CVE mapped
// Rule name: Movable Type web process starts a shell or download tool
// Prerequisites: CrowdStrike Falcon LogScale | linux-macos | Process creation with parent arguments and child image
// Related YARA-L rule: movable_type_perl_web_spawning_shell
// Scope: Validate parent context and expected administrative activity.
// Severity: HIGH
// MITRE ATT&CK: T1059
// Enterprise visibility: Partial
// Tuning: Review CGI maintenance and confirm the web request.

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(perl|httpd|apache2|nginx)(\.exe)?$/i
| ImageFileName=/(^|[\\\/])(sh|bash|dash|cmd\.exe|powershell\.exe|curl|wget)$/i
| join(query={#event_simpleName=ProcessRollup2 | CommandLine=/(mt\.cgi|movabletype|mt-)/i}, field=[cid,aid,ParentProcessId], key=[cid,aid,TargetProcessId])
| table([@timestamp, cid, aid, ComputerName, ParentBaseFileName, ImageFileName, CommandLine])
