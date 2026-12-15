# Architecture

```
            training (offline)                                   live (sensor)
 labelled PCAPs ──► features.extractor ──► labelling          NIC / pcap ──► features.extractor ──► detection.detector (model)
  (CICDDoS2019,       (profile from          (payload,                         (same profile,          │
   lab captures)       config/extraction)     capture)                          from the model card)   ▼
        │                                                         │        detection.windows (10 s per destination)
        ▼                                                         └──────► detection.volumetric (packets/s rule) ─┐
 scripts/data/build_training_set.py ─► ddos_sentry.training ─► models/<name>/   │                                 │
                                         (val split only)       model.joblib    ▼                                 ▼
                                                                model_card.json  alerts ──► detection.incidents ──► sensor.outbox
                                                                                                                   │ (spool file)
                                                                                    web/api/ingest.php ◄───────────┘
                                                                                    web/api/heartbeat.php ◄── sensor.heartbeat (30 s)
                                                                                    MySQL ──► dashboard / alerts / reports / settings
                                                                                    web/api/analyze.php ──► ddos_sentry.api (Flask)
```

One word per concept, the same in code, database and dashboard: **packet → flow → window → alert → incident**.

| Part | Code | Notes |
| --- | --- | --- |
| Feature list, labels, families | `src/ddos_sentry/schema.py` | the only copy of the 20 features |
| Extractor | `features/extractor.py`, `features/profiles.py` | `FlowTable`: idle + active timeout, at most 200,000 open flows (LRU eviction, counted). Profiles: `cic_v3` (imitates CICFlowMeter CSV, for model v3), `live_v4` (real flags, idle 20 s, active 10 s) |
| Model loading | `detection/model_bundle.py` | model + `model_card.json`; refuses a missing card, a changed file (sha256) or a card whose profile differs from `config/extraction.yaml` |
| Model scoring | `detection/detector.py` | optional attack-probability threshold from the card |
| Windows | `detection/windows.py` | ≥ `min_flagged` flagged flows to one destination in 10 s → alert; `conf_min` → "family (type uncertain)" |
| Rate rule | `detection/volumetric.py` | packets/s per destination ≥ floor (1000) and ≥ mean + 6 std of that destination's baseline for 3 s; ignores SYN-ACK/RST backscatter; model_version `rule:volumetric@1` |
| Incidents | `detection/incidents.py` | windows of one destination and protocol group merge; closed after 60 s quiet |
| Allowlist | `detection/allowlist.py` | CIDRs from `config/sensor.yaml` |
| Sensor | `sensor/main.py`, `capture.py`, `outbox.py`, `heartbeat.py`, `config_remote.py` | `python -m ddos_sentry.sensor`; thresholds re-read from the web settings every 30 s; spool file keeps alerts and incidents during backend outages |
| API | `api/app.py` | `python -m ddos_sentry.api`; same model loader as the sensor; fail closed |
| Backend | `web/api/*.php`, `web/lib/lib.php`, `web/sql/*.sql` | alerts need evidence + model/rule version; incidents upserted by key; `heartbeat.php` → "Sensor offline" after 90 s |

Latency: the rate rule alerts about 3 s after a flood passes its threshold. Model alerts come once a window has
ended and its flows were scored (about 10-20 s with `live_v4`; up to window + quiet ≈ 30 s with `cic_v3`).
