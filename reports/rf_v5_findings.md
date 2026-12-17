# rf_v5 — findings (not adopted; production stays rf_v3)

rf_v5 = rf_v4 recipe + CIC-IDS2017 PCAPs (Monday benign hour, Wednesday Slowloris / Slowhttptest / Hulk / GoldenEye),
labels from the KU Leuven corrected CSVs. Hulk was cut from 94 % of its file (the last 152 MB part did not reach the
workspace); training uses at most 20,000 rows per class, so this changes little.

## Seen captures (training day; optimistic)
- Slow HTTP and HTTP flood windows found: Slowloris 0.95, Slowhttptest 0.85, Hulk 0.88, GoldenEye 0.95 window recall.
- Monday benign hour: 0 alerts. CICDDoS2019 results unchanged from rf_v4.

## Holdout, run once
- 2018-11-03: same picture as rf_v4 (LDAP, MSSQL, NetBIOS, Syn, UDP detected; Portmap 5/6 windows, wrong family;
  UDPLag missed); benign 4.9 min: 0 alerts.
- **CIC-IDS2017 Friday (LOIC DDoS): 0 of 230 attack windows detected; 2 false-alarm alerts.**

## Why Friday failed
The training script picks the threshold so that at most 1 % of benign *flows* are flagged. With the live_v4 profile
many benign flows have a single packet and look like attack flows, so the threshold went up to 0.9. The LOIC flows got
an attack probability of about 0.78 (median), just below it. At the window level the detector already needs 10 flagged
flows to one destination, which filters single noisy flows; the flow-level rule was too strict for this profile.

## What this means
- The threshold rule must be decided on validation data at the window level (or ignore 1-packet flows), BEFORE
  looking at any holdout. Any new model built after this finding has had its threshold idea influenced by the Friday
  result, so its Friday score must be reported as a second look, not as a clean holdout.
- Decision for the project owner: keep rf_v3 in production; rf_v5 stays an experiment.
