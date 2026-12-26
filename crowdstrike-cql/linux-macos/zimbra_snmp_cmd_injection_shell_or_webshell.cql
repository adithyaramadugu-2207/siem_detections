// Description: Zimbra service launches a suspicious command or writes a JSP file. Investigate as partial evidence. Check mail maintenance, package updates and approved JSP deployments on the server.
// CVE: No specific CVE mapped
// Rule name: Zimbra service launches a suspicious command or writes a JSP file
// Severity: HIGH
// MITRE ATT&CK: T1059, T1505.003
// Enterprise visibility: Partial
// Prerequisites: Linux Zimbra hosts only. Process creation with hostname, child and parent image paths and child arguments. Process branch only. Monitor JSP creation separately.
// Related YARA-L rule: zimbra_snmp_cmd_injection_shell_or_webshell

#event_simpleName=ProcessRollup2
| event_platform=Lin
| ParentBaseFileName=/^(zmsnmptrap|snmptrapd|snmpd|postfix|java|nginx)$/i
| ImageFileName=/(^|[\\\/])(sh|bash|dash|python|python3|perl|curl|wget)$/i
| CommandLine=/(id|whoami|curl|wget|bash|base64|\/opt\/zimbra)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
