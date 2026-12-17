"""Corrected CIC-IDS2017 label join: overlap in time on the same 5-tuple; Attempted -> BENIGN; out of scope -> drop."""
import pandas as pd

from ddos_sentry.features import extractor as v5
from ddos_sentry.labelling.csv_join import CsvIndex, label_flows, map_label


def flow(src, sport, dst, dport, t0, t1, proto=6):
    f = v5.Flow(1, v5.Pkt(1, proto, (src, sport), (dst, dport), 0, t0, 2, "S"))
    f.last = t1
    return f


def test_map_label():
    assert map_label("DoS Hulk") == "HTTPFlood" and map_label("DDoS") == "HTTPFlood"
    assert map_label("DoS Slowloris") == "SlowHTTP" and map_label("DoS Hulk - Attempted") == "BENIGN"
    assert map_label("Portscan") is None and map_label("BENIGN") == "BENIGN"


def test_join_by_tuple_and_time():
    t = 1499262000.0      # 2017-07-05 13:40:00 UTC
    df = pd.DataFrame({
        "Src IP": ["172.16.0.1", "172.16.0.1", "192.168.10.5", "10.0.0.1"],
        "Src Port": [40000, 40001, 5555, 1], "Dst IP": ["192.168.10.50"] * 3 + ["192.168.10.50"],
        "Dst Port": [80, 80, 443, 22], "Protocol": [6, 6, 6, 6],
        "Timestamp": pd.to_datetime([t, t, t, t], unit="s").strftime("%Y-%m-%d %H:%M:%S.%f"),
        "Flow Duration": [30e6, 5e6, 5e6, 5e6],
        "Label": ["DoS Hulk", "DoS Hulk - Attempted", "BENIGN", "Portscan"]})
    idx = CsvIndex(df)
    flows = [flow("192.168.10.50", 80, "172.16.0.1", 40000, t + 20, t + 25),   # reversed direction, inside span
             flow("172.16.0.1", 40001, "192.168.10.50", 80, t + 1, t + 2),     # attempted -> benign
             flow("192.168.10.5", 5555, "192.168.10.50", 443, t + 100, t + 101),  # no time overlap -> drop
             flow("10.0.0.1", 1, "192.168.10.50", 22, t, t + 1),               # port scan -> drop
             flow("1.2.3.4", 9, "192.168.10.50", 80, t, t + 1)]                 # unknown tuple -> drop
    labels, why = label_flows(flows, idx)
    assert labels == ["HTTPFlood", "BENIGN", None, None, None]
    assert sum(why.values()) == 3


def test_index_for_only_csv_join(tmp_path):
    from ddos_sentry.labelling.csv_join import index_for
    assert index_for({"method": "payload"}, tmp_path) is None
