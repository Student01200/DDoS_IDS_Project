
LABEL_MAP = {
    "BENIGN": "BENIGN",
    "DrDoS_DNS": "DNS",
    "DrDoS_LDAP": "LDAP",
    "LDAP": "LDAP",
    "DrDoS_MSSQL": "MSSQL",
    "MSSQL": "MSSQL",
    "DrDoS_NetBIOS": "NetBIOS",
    "NetBIOS": "NetBIOS",
    "DrDoS_NTP": "NTP",
    "DrDoS_SNMP": "SNMP",
    "DrDoS_SSDP": "SSDP",
    "DrDoS_UDP": "UDP",
    "UDP": "UDP",
    "Syn": "Syn",
    "TFTP": "TFTP",
    "UDP-lag": "UDPLag",
    "UDPLag": "UDPLag",
    "WebDDoS": "WebDDoS",
    "Portmap": "Portmap"
}

training_labels = {
    "BENIGN", "DrDoS_DNS", "DrDoS_LDAP",
    "DrDoS_MSSQL", "DrDoS_NetBIOS",
    "DrDoS_NTP", "DrDoS_SNMP",
    "DrDoS_SSDP", "DrDoS_UDP",
    "Syn", "TFTP", "UDP-lag", "WebDDoS"
}

test_labels = {
    "BENIGN", "LDAP", "MSSQL", "NetBIOS",
    "Portmap", "Syn", "UDP", "UDPLag"
}

train_classes = {LABEL_MAP[x] for x in training_labels}
test_classes = {LABEL_MAP[x] for x in test_labels}

print("Training classes:", sorted(train_classes))
print("Number of training classes:", len(train_classes))

print("\nClasses in test but not training:")
print(sorted(test_classes - train_classes))
