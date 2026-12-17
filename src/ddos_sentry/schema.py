"""The ONE place where the feature list, label names and attack families are defined.
Every other module and script imports them from here."""

FEATURES = [
    "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Flow IAT Mean", "Packet Length Mean", "SYN Flag Count",
    "ACK Flag Count", "Protocol", "Fwd Packets/s", "Bwd Packets/s",
    "Fwd Packet Length Mean", "Bwd Packet Length Mean",
    "Fwd Packet Length Std", "Bwd Packet Length Std",
    "Flow IAT Std", "Flow IAT Max", "Fwd IAT Mean", "Bwd IAT Mean",
]
FEATURES_20 = FEATURES          # old name, kept for the dataset helpers

# Column names that other CICFlowMeter releases use for the same features (e.g. corrected CIC-IDS2017).
FEATURE_ALIASES = {
    "Total Fwd Packet": "Total Fwd Packets",
    "Total Bwd packets": "Total Backward Packets",
    "Total Length of Fwd Packet": "Total Length of Fwd Packets",
    "Total Length of Bwd Packet": "Total Length of Bwd Packets",
}

LABEL_MAP = {
    "BENIGN": "BENIGN", "DrDoS_DNS": "DNS", "DNS": "DNS",
    "DrDoS_LDAP": "LDAP", "LDAP": "LDAP",
    "DrDoS_MSSQL": "MSSQL", "MSSQL": "MSSQL",
    "DrDoS_NetBIOS": "NetBIOS", "NetBIOS": "NetBIOS",
    "DrDoS_NTP": "NTP", "NTP": "NTP",
    "DrDoS_SNMP": "SNMP", "SNMP": "SNMP",
    "DrDoS_SSDP": "SSDP", "SSDP": "SSDP",
    "DrDoS_UDP": "UDP", "UDP": "UDP",
    "Syn": "Syn", "SYN": "Syn", "TFTP": "TFTP",
    "UDP-lag": "UDPLag", "UDPLag": "UDPLag",
    "WebDDoS": "WebDDoS", "Portmap": "Portmap",
    # corrected CIC-IDS2017 and our lab captures
    "DDoS": "HTTPFlood", "DDoS LOIC": "HTTPFlood", "HTTPFlood": "HTTPFlood",
    "DoS Hulk": "HTTPFlood", "DoS GoldenEye": "HTTPFlood",
    "DoS Slowloris": "SlowHTTP", "DoS Slowhttptest": "SlowHTTP", "SlowHTTP": "SlowHTTP",
    "UDPFlood": "UDP", "SynFlood": "Syn",
}

FAMILY = {"DNS": "UDP reflection", "LDAP": "UDP reflection", "MSSQL": "UDP reflection", "NTP": "UDP reflection",
          "NetBIOS": "UDP reflection", "SNMP": "UDP reflection", "SSDP": "UDP reflection", "TFTP": "UDP reflection",
          "Portmap": "UDP reflection", "UDP": "UDP flood", "UDPLag": "UDP flood", "Syn": "TCP SYN flood",
          "WebDDoS": "Application-layer", "HTTPFlood": "HTTP flood", "SlowHTTP": "Slow HTTP"}


def family_of(label):
    return FAMILY.get(label, "Other")
