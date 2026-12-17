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

## Follow-up: the window-level rule (rf_v6 attempt, 17 Dec)
The rule was written and committed before training (commit e6727c6): lowest threshold >= 0.5 whose benign
(destination, 10 s) windows on val raise no alert. It chose **0.9 again**, so rf_v6 would be the same model with the same
threshold as rf_v5; it was not kept and not evaluated on the holdout (that would only repeat the rf_v5 numbers).
- 49-50 benign windows alert below 0.9; almost all come from one Monday host (192.168.10.25) sending bursts of
  single-packet flows to internet web servers.
- On val, attack windows found change little with the threshold (128 of 153 at 0.5, 126 at 0.9). Val gives no reason
  to lower it.
- Correction to the first diagnosis: the threshold is not the whole story. The Friday LOIC flows (median attack
  probability 0.78) look different from the Hulk / GoldenEye flows the model learned from (above 0.9 on val). This is
  a generalisation gap between attack tools; a fix needs training data that contains LOIC-style HTTP floods
  (for example CSE-CIC-IDS2018), not a different threshold.

## What this means
- The threshold rule must be decided on validation data at the window level (or ignore 1-packet flows), BEFORE
  looking at any holdout. Any new model built after this finding has had its threshold idea influenced by the Friday
  result, so its Friday score must be reported as a second look, not as a clean holdout.
- Decision for the project owner: keep rf_v3 in production; rf_v5 stays an experiment.
