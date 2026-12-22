// External Scan Targeting WAF/App Admin Endpoints (/mgmt/tm, /wp-admin) (T1595, T1190)
#event_simpleName=ProcessRollup2 | CommandLine=/(\/mgmt\/tm\/|\/actuator\/env)/i | table([@timestamp, cid, ComputerName, CommandLine])
