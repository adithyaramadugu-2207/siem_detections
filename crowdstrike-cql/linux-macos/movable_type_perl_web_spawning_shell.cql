// Description: Detects perl/httpd/nginx processes on Movable Type CMS hosts spawning OS shells or download utilities (CVE-2026-125615, CVE-2026-144980).
// CVE: CVE-2026-125615, CVE-2026-144980
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-125615
// MITRE ATT&CK: T1190, T1059
// Severity: HIGH

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(perl|httpd|apache2|nginx)(\.exe)?$/i
| CommandLine=/(mt\.cgi|movabletype|id|whoami|curl|wget|bash|sh)/i
| ImageFileName=/(sh|bash|dash|cmd\.exe|powershell\.exe|curl|wget)$/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
