// WAF JNDI/Log4Shell or Server-Side Template Injection Payload (T1190)
#event_simpleName=ProcessRollup2 | CommandLine=/\$\{jndi:/i | table([@timestamp, cid, ComputerName, CommandLine])
