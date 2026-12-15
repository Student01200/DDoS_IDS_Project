# Evaluation

Generated numbers live in `reports/` (`evaluation_<model>.md/json`, `holdout_<model>.json`,
`compare_algorithms_live_v4.json`). Re-run: `python scripts/eval/evaluate.py --model models/rf_v4 [--holdout]`.

## Flow level, validation split (model rf_v4, profile live_v4)

| Algorithm (same split) | macro-F1 | benign flows flagged | attack flows missed | attack flows with wrong type |
| --- | --- | --- | --- | --- |
| **Random Forest (chosen)** | **0.890** | **0.9 %** | **0.0 %** | 3.7 % |
| Decision Tree | 0.885 | 2.1 % | 0.1 % | 3.7 % |
| KNN (k=5) | 0.743 | 6.7 % | 0.0 % | 8.3 % |
| SVM RBF (17,527-row subset) | 0.704 | 5.8 % | 0.0 % | 13.4 % |

Wrong types are mostly inside the UDP-reflection family (LDAP↔SNMP, MSSQL↔SSDP); the alert then shows the family,
or "family (type uncertain)" when confidence < 0.8. Per-class recall: SNMP 0.77, LDAP 0.80, UDPLag 0.82, others ≥ 0.96.

## Through the real sensor (window level)

Holdout day 2018-11-03, frozen models, run once each:

| Capture | rf_v3 (cic_v3) | rf_v4 (live_v4) |
| --- | --- | --- |
| LDAP, MSSQL, NetBIOS, Syn | detected, 1 incident, right family, 3 s | detected, 1 incident, right family, 3 s |
| UDP (payload: SSDP) | detected, incident family **wrong** (UDP flood), 18 s | detected, right family, 10 s |
| Portmap (payload: TCP SYN) | 4 of 6 windows, family wrong, 37 s | 5 of 6 windows, family wrong, 26 s |
| UDPLag (payload: TCP SYN, 88 flows) | **missed** | **missed** |
| benign 4.9 min | 0 alerts | 0 alerts |

The 3 s cases are the packet-rate rule; the model confirms the type in the same incident. The holdout slices were cut
by the dataset's schedule, so Portmap and UDPLag slices actually carry small TCP SYN traffic; neither detector raises
a correct incident for these low-rate cases.

First holdout run of rf_v4 exposed duplicate rule alerts per window (a counting bug, fixed; model unchanged). That
output is kept in `reports/holdout_rf_v4_run1_duplicate_rule_alerts.json`.

## Throughput

One Python process handles about **18,000 packets/s** (dec_Syn replay, cloud VM). A sustained flood above that is
partly dropped (≈ 63 % at 50,000 pps); the sensor counts and reports drops. Measure again on the lab machine.

## Not measured yet (needs the lab, docs/LAB.md)

- false alarms over 24 hours of real benign traffic (target to agree with the supervisor, e.g. ≤ 1 incident/day)
- live detection latency and drops on the victim machine for each lab attack
- HTTP flood and slow-HTTP classes (need corrected CIC-IDS2017 or lab captures)
