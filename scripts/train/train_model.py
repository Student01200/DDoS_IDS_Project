"""Train the production model (v3) from the signature-relabelled training sample.

usage:
    python scripts/train/train_model.py [--data training_sample_v3.csv] [--out random_forest_v3.joblib]
                       [--verify models/rf_v3/model.joblib]

The training sample comes from `sample_training_timestrat.py --timeline signature_timeline_dec1.csv`
(attack rows relabelled by PCAP payload signatures). All rows are used for the final model;
day 2018-11-03 is never read here (it stays a holdout, evaluated once with `scripts/eval/evaluate_holdout.py`).

Settings are the ones stored in the adopted model: RandomForestClassifier(n_estimators=100,
random_state=0, other values at scikit-learn defaults). With the same scikit-learn version
(see requirements.txt) and the same data, the result is identical to the adopted model;
--verify compares predictions with it row by row.
"""
import argparse
import hashlib
import sys

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

from ddos_sentry.schema import FEATURES

NOTE = ("v3: time-stratified sample relabelled by PCAP payload signatures "
        "(training_sample_v3.csv, day 2018-12-01); adopted 2026-12-05")

ap = argparse.ArgumentParser()
ap.add_argument("--data", default="training_sample_v3.csv")
ap.add_argument("--out", default="models/rf_v3/model.joblib")
ap.add_argument("--verify", default=None, help="existing model to compare predictions with")
a = ap.parse_args()

df = pd.read_csv(a.data, usecols=FEATURES + ["Label"])
if df[FEATURES].isna().any().any() or np.isinf(df[FEATURES].to_numpy(dtype=float)).any():
    sys.exit("ERROR: training data contains NaN/inf in the feature columns; fix the sample, do not train on it")
X, y = df[FEATURES], df["Label"]
print("rows:", len(df))
print(y.value_counts().to_string())

model = RandomForestClassifier(n_estimators=100, random_state=0, n_jobs=-1)
model.fit(X, y)
joblib.dump({"model": model, "features": list(FEATURES), "note": NOTE}, a.out)
print("saved", a.out, "sha256:", hashlib.sha256(open(a.out, "rb").read()).hexdigest()[:12])

if a.verify:
    old = joblib.load(a.verify)
    if list(old["features"]) != list(FEATURES):
        sys.exit("VERIFY FAILED: feature lists differ")
    p_new, p_old = model.predict(X), old["model"].predict(X)
    same = float((p_new == p_old).mean())
    print(f"verify: predictions identical to {a.verify} on {same:.4%} of training rows")
    if same < 1.0:
        print("note: not identical. Check scikit-learn version and the training file.")
