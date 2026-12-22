// DLP: Mass File Copy to USB / Removable Storage (T1052.001)
#event_simpleName=/FileWritten/ | TargetFileName=/^[E-Z]:\\/i | groupBy([cid, ComputerName, UserName], function=count()) | _count >= 50
