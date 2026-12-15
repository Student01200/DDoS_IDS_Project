# 0001 One extractor for training and live (2026-12-14)

**Decision.** Train on features our own extractor computes from labelled PCAPs, not on published CICFlowMeter CSVs.
**Why.** Imitating the CSV (including its bugs: doubled first packet, SYN=0/ACK=SYN) made live parity hard to prove.
With one extractor parity holds by construction (as in LUCID and NFStream's own examples).
**Consequences.** Extraction settings are named profiles recorded in each model card; the sensor refuses a model whose
profile differs. Model v3 keeps the `cic_v3` profile; v4 uses `live_v4`.
