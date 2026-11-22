# DDoS IDS — Reviewed Starter / نسخة منظمة للمشروع

This is a **source-based starter refactor**, not a complete deployable IDS. The original 35+ scripts from the uploaded ZIP are preserved unchanged in `legacy/`. No training data, trained models, or frontend were included in the archive. No real-data training or live detection has been performed in this deliverable.

## Quick start (Windows PowerShell)

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pytest -q
```

Copy your local existing CSV files (do not commit them):

```powershell
Copy-Item "C:\path\to\training_sample.csv" "data\processed\training_sample.csv"
Copy-Item "C:\path\to\external_test_sample.csv" "data\processed\external_test_sample.csv"
```

Audit before training:

```powershell
python scripts/audit_data.py --input data/processed/training_sample.csv
python scripts/audit_data.py --input data/processed/external_test_sample.csv --output reports/external_audit.json
```

Run preliminary controlled comparisons (SVM and KNN can take time):

```powershell
python scripts/compare_models.py --input data/processed/training_sample.csv --models dt rf
python scripts/compare_models.py --input data/processed/training_sample.csv --models knn svm
```

**Note:** The second command overwrites the baseline summary.csv with the two latest algorithms; run all four together for one combined summary, or use different `--output-dir` values. Models/metrics from each run are preserved if the names differ.

Once the team approves the final model and holds out the external data, evaluate **once**:

```powershell
python scripts/evaluate_holdout.py --model reports/baseline/rf_model.joblib --input data/processed/external_test_sample.csv
```

The script reports Portmap separately as an unseen class; do not interpret Portmap attack-vs-normal detection as correct subtype classification.

## Folder layout

- `legacy/`: untouched original source files, for reference and regression checks.
- `src/ddos_ids/`: shared schema, label normalization, audit, and metrics.
- `scripts/`: runnable data audit, baseline model comparison, final holdout evaluation.
- `tests/`: lightweight unit tests (no external dataset required).
- `docs/ROADMAP.md`: full completion roadmap and decision flowchart.
- `docs/FEATURE_PARITY_CHECKLIST.md`: criteria for validating live feature extraction.
- `data/raw/`, `data/processed/`, `reports/`, `models/`: local artifacts; excluded from Git.

## Important warnings

1. **Do not push datasets or secrets to GitHub.** `.gitignore` excludes common generated files.
2. **Do not trust raw random-split scores as final generalization.** Investigate leakage and provenance first.
3. **Do not use the external holdout to tune hyperparameters.** It has already been inspected in previous experiments; a fresh final holdout is preferable.
4. **Do not use the legacy live feature extractor for deployed inference until feature parity is validated.**
5. **SVM budget differs:** `--svm-max-per-class` defaults to 2,000 per class to control runtime; results must be interpreted accordingly.

See `docs/ROADMAP.md` for milestones, owners, acceptance criteria and decision paths.
