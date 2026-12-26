// Description: Detects Zimbra SNMP/mail processes spawning OS shells or dropping JSP webshells (CVE-2026-73570).
// CVE: CVE-2026-73570
// Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-73570
// MITRE ATT&CK: T1190, T1059, T1505
// Severity: CRITICAL

#event_simpleName=ProcessRollup2
| event_platform=Lin
| ParentBaseFileName=/^(zmsnmptrap|snmptrapd|snmpd|postfix|java|nginx)/i
| ImageFileName=/(sh|bash|dash|python3?|perl|curl|wget)$/i
| CommandLine=/(id|whoami|curl|wget|base64|\/opt\/zimbra)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
