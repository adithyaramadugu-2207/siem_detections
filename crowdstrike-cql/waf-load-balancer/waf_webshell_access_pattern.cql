// WAF/Load Balancer Request to Suspicious Webshell URI (T1505.003)
#event_simpleName=ProcessRollup2 | ParentBaseFileName=/^(w3wp|httpd|nginx|apache2)(\.exe)?$/i | ImageFileName=/(cmd|powershell|sh|bash)/i | table([@timestamp, cid, ComputerName, CommandLine])
