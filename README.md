# DDoS Sentry — ML-based DDoS intrusion detection (CICDDoS2019)

Graduation project. A Python sensor turns network packets into flows, a Random Forest
classifies each flow, flows are grouped into 10-second windows per destination, and an
alert is raised only when enough suspicious flows agree. Alerts are stored by a PHP/MySQL
backend and shown on a web dashboard.

```
packets -> flows -> 20 features -> Random Forest (v3) -> 10 s windows -> alert rule
        -> PHP + MySQL (ingest.php) -> dashboard
```

## Model
`random_forest_v3.joblib` is the **adopted production model** (decision of 2026-12-05).
It was trained on `training_sample_v3.csv`, where labels were corrected using payload
signatures (CICDDoS2019 labels follow the attack schedule, not the packet content).
The previous model `random_forest_20_features.joblib` is kept locally as a fallback only.
Day 2018-11-03 is a **holdout**: it must be evaluated once, with the frozen model.

Not yet measured: false-alarm rate on long benign traffic, type accuracy for LDAP /
UDPLag / Portmap, and the final holdout result.

## Layout
| Path | Purpose |
| --- | --- |
| `sensor.py` | live capture / pcap replay, windows, alerts, retry spool |
| `ids_core.py`, `extract_flow_features_v5_modes.py` | detector, windows, 20-feature extractor |
| `api/app.py` | Flask service: `/health`, `/predict`, `/analyze` (X-API-Key) |
| `web/` | HTML pages, PHP API (`web/api`), SQL schemas, CLI tools |
| `payload_signatures.py`, `relabel_*.py`, `sample_training_timestrat.py` | label correction and training sample |
| `prepare_*_slices.py`, `pick_members.py`, `cut_*.py`, `zip_pcap_index.py` | cut slices out of the big dataset archives |
| `align_with_csv.py`, `mismatch_analysis.py`, `eval_slice.py`, `cache_slice_features.py`, `compare_models_live.py` | evaluation and comparison |
| `train_v3.py` | trains the production model v3 (reproduces the adopted model, `--verify`) |
| `train_decision_tree.py`, `train_knn.py`, `train_svm.py`, `train_random_forest.py`, `tune_random_forest.py` | baseline algorithms (DT, RF, KNN, SVM) |
| `src/ddos_ids`, `scripts/`, `tests/` | schema/metrics helpers, holdout evaluation, tests |
| `docs/` | `SETUP_WINDOWS.md` (XAMPP run guide), roadmap, feature-parity checklist |

Datasets, pcap/csv slices and other large models are **not** in git (see `.gitignore`).
Small reproducibility inputs (`signature_timeline_*.csv`, `pcap_index*.csv`) and the v3
model are.

## Run (Windows + XAMPP)
See `docs/SETUP_WINDOWS.md`. Short version: start Apache and MySQL, run
`xampp_setup.bat` once, then `start_flask.bat`, open `web/login.html`, and use
`demo_replay.bat` for a demo or `start_sensor.bat "<interface>"` (as Administrator) for live capture.

## Tests
```
pip install -r requirements.txt
python -m pytest tests/test_api.py tests/test_sensor.py
bash tests/test_php_backend.sh      # needs php-cli
```

## Security notes
No default account (create the admin with `web/tools/create_user.php`), secrets only in
`web/config.local.php` (git-ignored), alerts without evidence or model version are rejected,
and the system fails closed when a component is down.
