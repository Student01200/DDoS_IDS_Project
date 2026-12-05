# DDoS IDS: Completion roadmap / خارطة إكمال المشروع

**Status (2026-12-05):** working pipeline (sensor, Flask, PHP backend, dashboard) with model v3 adopted; evaluation phases below are still open. Old scripts were archived outside git. Do not treat model scores as deployment performance until feature parity and leakage audits pass.

## Phase 0 — Baseline inventory (0.5–1 day)
- Confirm which folder is the source of truth and commit ID; inventory raw data, labels, scripts, model artifacts and frontend in a separate repository if necessary.
- Record dataset provenance: CICDDoS2019 training day `01-12`, external day `03-11`; label mappings; class counts; feature list.
- Output: versioned manifest (manifest.json), agreed naming conventions, reproducible setup.
- Gate: if missing or mismatched files, **stop**; recover them before training.

## Phase 1 — Data audit and split design (1–3 days)
- Run `scripts/audit_data.py` on existing `training_sample.csv` and `external_test_sample.csv`.
- Audit missing/infinite values, conflicting feature vectors, exact duplicates, labels, per-class counts, and sample provenance.
- Existing sample scripts use hard-coded paths and reservoir sampling; keep for historical reference, but regenerate only after a written sampling policy is approved.
- Avoid leakage: hash feature+label rows across sets; examine shared flow/session identifiers and capture-day separation. Exact duplicate checks are necessary but not sufficient.
- Never drop duplicates or rebalance classes without documenting the impact; preserve a realistic test distribution alongside a balanced training experiment.
- Output: data_audit.json, overlap_report, class_distribution.csv, frozen validation protocol.
- Gate: if leakage found, rebuild splits and rerun baseline; if class absent, mark per-class metric **not evaluated**, not zero performance.

## Phase 2 — Fair model baseline (1–3 days)
- Use 20 identical features, same random seed, same validation rows and train-only preprocessing for DT/RF/KNN/SVM. SVM subset is a **compute-budget exception** and must be documented, not described as an identical training budget.
- Run `scripts/compare_models.py` and compare binary precision/recall/F1, macro-F1, per-class recall, false positives, inference time and training cost.
- This random split is only a preliminary benchmark: replace with a leakage-aware group/day split where identifiers/provenance permit.
- Report Syn and UDPLag false negatives explicitly; include confusion matrices with fixed class ordering.
- Output: one JSON report and serialized pipeline per algorithm, summary.csv.
- Gate: if metrics collapse after leakage-safe split, investigate domain shift/features rather than tuning on external test.

## Phase 3 — Controlled improvement (2–4 days)
- Freeze external day 03-11 as a **holdout**; do not repeatedly select hyperparameters from its results.
- Diagnose Syn: missed vs detected flows, backward packet counts, flow duration and rate distributions; inspect feature importance and per-class errors on validation only.
- Run one-variable-at-a-time RF depth/leaf/class-weight experiments using a fixed validation design. Evaluate effects on normal false alarms.
- If imbalance is changed, do so inside training folds only. Consider binary-vs-multiclass architecture only as a separate experiment, not a guaranteed improvement.
- Output: experiment table with configuration, seed, validation metrics, decision and rationale.
- Gate: promote a candidate only if the chosen objective improves without unacceptable false alarms.

## Phase 4 — Packet-to-feature parity (2–5 days, critical)
- Compare `legacy/extract_flow_features.py` against the **actual** CICFlowMeter version and feature definitions used by CICDDoS2019.
- Current extractor uses `len(bytes(layer.payload))`, `statistics.stdev`, and custom bidirectional flow timeout/direction logic. These may differ from the dataset generator. Validate packet-length convention, sample vs population standard deviation, first-packet direction, flow termination, timeout, zero-duration handling, TCP flag counting, units and inter-arrival times.
- Use small controlled PCAPs; generate a reference CSV and compare every feature with tolerances; test TCP, UDP, bidirectional, zero-duration and timeout cases.
- Output: parity_report.csv, tests, corrected reusable extractor module.
- Gate: **no live ML inference** until parity is established or a new model is trained using exactly the live extractor's feature definitions.

## Phase 5 — End-to-end backend (2–4 days)
- Implement capture -> flow aggregation -> feature validation -> saved preprocessing/model pipeline -> prediction -> structured alert/log.
- Choose capture window and incomplete-flow policy; handle permissions, interface selection, packet loss, backpressure and graceful shutdown.
- Output: one reproducible CLI demonstration with timestamped alerts, model version and sanitized flow identifiers.
- Gate: if feature schema differs or model unavailable, fail closed with a clear error, not a fabricated prediction.

## Phase 6 — UI integration and security (2–4 days)
- Frontend code is **not in the uploaded archive**; obtain it separately. Define API schema for status, alerts, recent traffic and reports.
- Integrate Login, Dashboard, Alerts & Logs, Reports/Export, Settings as actually implemented. Validate authorization, input sanitization and secrets handling.
- Output: integrated app, sample screenshots and demo instructions.
- Gate: no alert appears unless backed by a stored inference record.

## Phase 7 — Final evaluation and defense (2–3 days)
- Freeze model/configuration before final external holdout. Run `scripts/evaluate_holdout.py` **once** for final reporting; report known-class performance separately from unseen Portmap attack-vs-normal detection.
- Measure CPU/RAM, throughput, end-to-end alert latency, packet loss, normal false alarm rate, and failure behavior on controlled authorized traffic.
- Produce architecture, use-case/sequence/activity diagrams, reproducibility instructions, limitations, and viva evidence.
- Output: final report, demonstration recording/screenshots, test checklist, reproducible release tag.
- Gate: all critical tests pass; otherwise report limitation honestly.

## Decision flowchart (Mermaid)

```mermaid
flowchart TD
 A[Inventory project and data] --> B{Files and schema valid?}
 B -- No --> C[Recover files and normalize labels] --> B
 B -- Yes --> D[Audit duplicates leakage and class coverage]
 D --> E{Leakage or split issue?}
 E -- Yes --> F[Rebuild training validation split] --> D
 E -- No --> G[Run fair model baseline]
 G --> H{Syn recall and false alarms acceptable?}
 H -- No --> I[Diagnose errors on validation and test one change] --> G
 H -- Yes --> J[Validate PCAP to feature parity]
 J --> K{Matches training feature definitions?}
 K -- No --> L[Fix extractor or retrain with matching features] --> J
 K -- Yes --> M[Connect capture model and alerts]
 M --> N{End-to-end tests pass?}
 N -- No --> O[Debug pipeline and rerun tests] --> M
 N -- Yes --> P[Integrate frontend]
 P --> Q[Freeze model and run final external holdout]
 Q --> R[Report limitations and deliver demo]
```

## File naming conventions
- `data/raw/`: original immutable inputs, never commit.
- `data/processed/training_sample.csv`, `data/processed/external_test_sample.csv`: current samples; do not overwrite silently.
- `src/ddos_ids/schema.py`: one source of truth for labels and 20 features.
- `scripts/audit_data.py`: read-only audit; `scripts/compare_models.py`: baseline experiments; `scripts/evaluate_holdout.py`: final external check.
- `reports/baseline/`: machine-readable metrics; `models/`: promoted model bundles; `legacy/`: untouched original scripts.
- `docs/ROADMAP.md`: implementation and decision gates; `docs/FEATURE_PARITY_CHECKLIST.md`: live-extractor acceptance tests.

## Responsibilities for two developers
- Developer A: provenance, leakage-safe splits, training, tuning, evaluation, model versioning.
- Developer B: feature-parity tests, capture/inference integration, API/UI integration.
- Shared review gate: approve feature schema and acceptance tests before integration.

## Known limitations of the starter
- No dataset/model binaries bundled, and no frontend files were present in the provided ZIP.
- Baseline scripts are designed to run locally; no measured results are claimed.
- Random stratified split is not sufficient evidence of generalization; deduplication and provenance must be addressed.
- Live feature extractor remains legacy code and is not approved for production use.
