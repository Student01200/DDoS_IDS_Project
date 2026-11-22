FEATURES_20 = [
    "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Flow IAT Mean", "Packet Length Mean", "SYN Flag Count",
    "ACK Flag Count", "Protocol", "Fwd Packets/s", "Bwd Packets/s",
    "Fwd Packet Length Mean", "Bwd Packet Length Mean",
    "Fwd Packet Length Std", "Bwd Packet Length Std",
    "Flow IAT Std", "Flow IAT Max", "Fwd IAT Mean", "Bwd IAT Mean",
]
LABEL_MAP = {
    "BENIGN":"BENIGN", "DrDoS_DNS":"DNS", "DNS":"DNS",
    "DrDoS_LDAP":"LDAP", "LDAP":"LDAP",
    "DrDoS_MSSQL":"MSSQL", "MSSQL":"MSSQL",
    "DrDoS_NetBIOS":"NetBIOS", "NetBIOS":"NetBIOS",
    "DrDoS_NTP":"NTP", "NTP":"NTP",
    "DrDoS_SNMP":"SNMP", "SNMP":"SNMP",
    "DrDoS_SSDP":"SSDP", "SSDP":"SSDP",
    "DrDoS_UDP":"UDP", "UDP":"UDP",
    "Syn":"Syn", "SYN":"Syn", "TFTP":"TFTP",
    "UDP-lag":"UDPLag", "UDPLag":"UDPLag",
    "WebDDoS":"WebDDoS", "Portmap":"Portmap",
}
