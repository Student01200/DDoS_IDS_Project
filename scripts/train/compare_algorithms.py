"""Compare Random Forest with Decision Tree, KNN and SVM on the SAME split of the extractor-built data (val only).
usage: python scripts/train/compare_algorithms.py --data data/processed/live_v4/flows.csv.gz [--svm-rows 20000]
Writes reports/compare_algorithms_<profile>.json. SVM is trained on a time-even subset (compute budget) - stated
in the report, not hidden."""
import argparse
import json
import time
from pathlib import Path

import pandas as pd
from sklearn.neighbors import KNeighborsClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC
from sklearn.tree import DecisionTreeClassifier

from ddos_sentry.training import evaluate, make_rf, time_even_cap, xy

ap = argparse.ArgumentParser()
ap.add_argument("--data", default="data/processed/live_v4/flows.csv.gz")
ap.add_argument("--cap", type=int, default=20000)
ap.add_argument("--svm-rows", type=int, default=2000, help="rows per class for SVM")
a = ap.parse_args()
d = pd.read_csv(a.data, low_memory=False)
tr = time_even_cap(d[d.split == "train"], a.cap)
Xt, yt = xy(tr)
Xv, yv = xy(d[d.split == "val"])
svm_tr = time_even_cap(tr, a.svm_rows)
Xs, ys = xy(svm_tr)
algos = {
    "RandomForest": (make_rf(), Xt, yt),
    "DecisionTree": (DecisionTreeClassifier(random_state=0, class_weight="balanced"), Xt, yt),
    "KNN(k=5)": (make_pipeline(StandardScaler(), KNeighborsClassifier(5, n_jobs=-1)), Xt, yt),
    f"SVM-RBF ({len(svm_tr)} rows)": (make_pipeline(StandardScaler(), SVC(class_weight="balanced", random_state=0)), Xs, ys),
}
res = {}
for name, (m, X, y) in algos.items():
    t0 = time.time()
    m.fit(X, y)
    fit_s = time.time() - t0
    t0 = time.time()
    r = evaluate(m, Xv, yv)
    pred_s = time.time() - t0
    res[name] = {k: r[k] for k in ("macro_f1", "benign_false_alarm_rate", "attack_missed_rate", "attack_wrong_type_rate",
                                   "per_class_recall")}
    res[name].update(fit_seconds=round(fit_s, 1), predict_ms_per_1000_flows=round(pred_s / len(Xv) * 1e6, 2))
    print(f"{name:<26} macroF1 {r['macro_f1']:.4f}  benignFA {r['benign_false_alarm_rate']:.4f}  missed {r['attack_missed_rate']:.4f}"
          f"  wrongType {r['attack_wrong_type_rate']:.4f}  fit {fit_s:.1f}s")
prof = Path(a.data).parent.name
Path("reports").mkdir(exist_ok=True)
Path(f"reports/compare_algorithms_{prof}.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
