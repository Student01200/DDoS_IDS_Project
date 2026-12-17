# DDoS Sentry — ML-based DDoS detection (graduation project)

Packets become flows, a Random Forest classifies each flow, flagged flows to one destination are grouped into 10-second
windows, and a packet-rate rule catches floods the flow model cannot see in time. Alert windows of one attack merge
into one **incident**. A PHP/MySQL backend stores everything and the dashboard shows incidents, alerts with their
evidence, traffic, and whether the sensor is alive.

```
packet -> flow -> 20 features -> Random Forest ┐
packet -> packets/s per destination (rule) ────┴-> 10 s windows -> alerts -> incidents -> PHP + MySQL -> dashboard
```

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/DATASETS.md](docs/DATASETS.md) ·
[docs/EVALUATION.md](docs/EVALUATION.md) · [docs/LAB.md](docs/LAB.md) · [docs/SETUP_WINDOWS.md](docs/SETUP_WINDOWS.md) ·
decisions in [docs/decisions/](docs/decisions/)

## Models

| Model | Trained on | Profile | Status |
| --- | --- | --- | --- |
| `models/rf_v3` | CICFlowMeter CSV rows of 2018-12-01, relabelled by payload | `cic_v3` | **default** (adopted 2026-12-05) |
| `models/rf_v4` | our extractor's flows from 2018-12-01 PCAPs, labelled from the PCAP side | `live_v4` | candidate: val macro-F1 0.890, holdout run once (EVALUATION.md) |

Each model folder has a `model_card.json` (features, extraction profile, classes, threshold, data hashes,
scikit-learn version, validation metrics). The sensor and the API refuse a model whose card does not match
`config/extraction.yaml`. Day 2018-11-03 is a holdout, evaluated once per frozen model.

## Layout

| Path | Purpose |
| --- | --- |
| `src/ddos_sentry/` | the package: `schema`, `features/`, `detection/`, `sensor/`, `api/`, `labelling/`, `datasets/`, `evaluation/`, `training.py` |
| `config/` | `sensor.yaml` (thresholds, allowlist), `extraction.yaml` (profile) |
| `scripts/data/` | `build_training_set.py` (PCAP → labelled flows), `cicddos2019/` slicing tools, `audit_data.py` |
| `scripts/train/` | `train_model.py` (= `ddos-train`), `compare_algorithms.py`, `baselines/`, `train_v3_legacy.py` |
| `scripts/eval/` | `evaluate.py` (one command → `reports/evaluation_<model>.md`), older slice tools |
| `scripts/lab/` | lab attack, benign-capture and run-report helpers (isolated network only) |
| `ops/windows/` | `xampp_setup.bat`, `db_upgrade.bat`, `start_flask.bat`, `start_sensor.bat`, `demo_replay.bat` |
| `web/` | pages, PHP API (`api/`), `lib/`, `sql/`, `tools/` |
| `models/`, `data/manifests/`, `reports/` | model folders, small committed inputs, generated results |
| `tests/` | `unit/`, `integration/` (PHP end-to-end), `fixtures/` |

Raw datasets are not in git (`data/raw/`).

## Run

Windows + XAMPP: see [docs/SETUP_WINDOWS.md](docs/SETUP_WINDOWS.md). Short version: start Apache and MySQL, run
`ops\windows\xampp_setup.bat` once, then `ops\windows\start_flask.bat`, open `web/login.html`, and use
`ops\windows\demo_replay.bat` for a demo or `ops\windows\start_sensor.bat "<interface>"` (as Administrator) live.

```
python -m pip install -e .[dev]
python -m ddos_sentry.sensor --pcap capture.pcap            # replay through the real sensor code
python scripts/data/build_training_set.py --raw-dir data/raw --profile live_v4
python scripts/train/train_model.py --name rf_v4 --tune
python scripts/eval/evaluate.py --model models/rf_v4
```

## Tests

```
python -m pytest                              # unit + API
bash tests/integration/test_php_backend.sh    # PHP backend end-to-end (needs php-cli with sqlite)
```
CI (`.github/workflows/ci.yml`) runs pyflakes, `php -l`, pytest and the PHP end-to-end test on every push.

## Limits

Traffic that does not reach the sensor's network card is not seen; encrypted application-layer attacks are out of
scope; rates above the measured throughput (~18,000 packets/s per Python process) are partly dropped and reported as
drops; reflection attacks are tested only by replaying captures. False alarms over 24 h of real traffic are not yet
measured (docs/LAB.md).

## Security

No default account (create the admin with `web/tools/create_user.php`), secrets only in `web/config.local.php`
(git-ignored), alerts without evidence or model/rule version are rejected, and the system fails closed when a part is
down or a model does not match its card.
