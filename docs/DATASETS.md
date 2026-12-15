# Datasets

| Source | Used for | Label method | Status |
| --- | --- | --- | --- |
| CICDDoS2019 day 2018-12-01, PCAP slices `dec_*.pcap` | training (first 70 % of each capture's time) and validation (last 30 %) | payload signature of the attacker packets of each flow (`labelling/pcap_labels.py`); other flows BENIGN; flows without a known signature dropped and counted | in use |
| CICDDoS2019 day 2018-11-03, slices `slice_*.pcap` | **holdout**, evaluated once per frozen model | same | in use |
| Own capture `normal_traffic_5min.pcap` | benign training | whole capture BENIGN | in use (5 min only) |
| Corrected CIC-IDS2017 (KU Leuven) + UNB PCAPs | benign traffic, HTTP floods, slow HTTP | `labelling/csv_join.py`: join our flows to the corrected CSV on 5-tuple + time overlap; "Attempted" → BENIGN; port scan, botnet and other out-of-scope attacks dropped; unmatched or conflicting flows dropped and counted | corrected CSVs downloaded. Friday cut done (18:55-19:17 UTC, 1.5 M packets): the join labels 116,177 flows HTTPFlood and 28,562 BENIGN, 13 of 144,752 flows unmatched (0.01 %). The UNB files are pcapng (the cutters handle it). Monday and Wednesday PCAPs downloading. Prepare: `python scripts/data/cicids2017/prepare_cuts.py <pcap folder>` (Monday 1 benign hour, the four Wednesday DoS attacks as separate files, Friday DDoS = holdout) |
| Lab captures (docs/LAB.md) | benign hours + one capture per attack | capture = label | **not captured yet** |
| StopDDoS captures | independent reflection test set | capture = label | not downloaded |

Why CICDDoS2019 labels are fixed from the PCAP side: UNB labels its CSV rows by time window, IPs, ports and protocol,
not by packet content, so e.g. the "DNS" period of 01-12 carries NTP payloads and "UDP" carries SSDP. In our 01-12
slices there is therefore **no real DNS or plain UDP-flood class**; those types are reported by family only.

Every capture, its source, day, label method and split is listed in `data/manifests/datasets.json`; the build writes
the sha256 of every input to `reports/build_<profile>.json`. Raw files are not in git (`data/raw/`).

Class table of the `live_v4` build (flows): `reports/class_table_live_v4.csv`. Its holdout column was built when only
5 of the 8 holdout captures were present; the holdout evaluation itself used all 8.

Known weaknesses: benign traffic is small (≈ 1,500 flows from 7 minutes) - the 24-hour benign capture and CIC-IDS2017
Monday are needed before the false-alarm rate can be stated per day. UDPLag (945 flows) and SNMP/LDAP are the classes
the model confuses most (see EVALUATION.md).
