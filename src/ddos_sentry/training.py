"""Train a model on flows built by scripts/data/build_training_set.py (our extractor, PCAP-side labels) and write
models/<name>/model.joblib + model_card.json. Model choice and threshold use the 'val' split only; holdout captures
are never read here.

usage: ddos-train --data data/processed/live_v4/flows.csv.gz --name rf_v4 [--tune]
       (or: python -m ddos_sentry.training ...)"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, f1_score

from ddos_sentry.features import profiles
from ddos_sentry.schema import FEATURES

SEED = 0


def time_even_cap(d, cap):
    """At most `cap` rows per class, taken evenly over time (deterministic, keeps the whole capture represented)."""
    out = []
    for _, g in d.groupby("Label"):
        g = g.sort_values("start")
        if len(g) > cap:
            g = g.iloc[np.linspace(0, len(g) - 1, cap).round().astype(int)]
        out.append(g)
    return pd.concat(out)


def xy(d):
    X = d[FEATURES].replace([np.inf, -np.inf], np.nan).fillna(0)
    return X, d["Label"].astype(str)


def predict_with_threshold(model, X, thr):
    proba = model.predict_proba(X)
    classes = np.asarray(model.classes_, dtype=object)
    b = list(classes).index("BENIGN")
    p_att = 1 - proba[:, b]
    m = proba.copy()
    m[:, b] = -1
    return np.where(p_att >= thr, classes[m.argmax(axis=1)], "BENIGN"), p_att


def evaluate(model, Xv, yv, thr=None):
    if thr is None:
        pred = model.predict(Xv)
    else:
        pred = predict_with_threshold(model, Xv, thr)[0]
    labels = sorted(set(yv) | set(pred))
    benign = yv == "BENIGN"
    attack = ~benign
    return {
        "macro_f1": round(float(f1_score(yv, pred, labels=sorted(set(yv)), average="macro", zero_division=0)), 4),
        "benign_false_alarm_rate": round(float((pred[benign.to_numpy()] != "BENIGN").mean()) if benign.any() else 0.0, 4),
        "attack_missed_rate": round(float((pred[attack.to_numpy()] == "BENIGN").mean()) if attack.any() else 0.0, 4),
        "attack_wrong_type_rate": round(float(((pred[attack.to_numpy()] != "BENIGN") &
                                                (pred[attack.to_numpy()] != yv[attack].to_numpy())).mean()), 4),
        "per_class_recall": {k: round(v["recall"], 4) for k, v in
                             classification_report(yv, pred, output_dict=True, zero_division=0).items() if k in labels},
        "confusion_labels": labels,
        "confusion": confusion_matrix(yv, pred, labels=labels).tolist(),
    }


def make_rf(**kw):
    p = dict(n_estimators=100, random_state=SEED, n_jobs=-1, class_weight="balanced_subsample", min_samples_leaf=1,
             max_depth=None)
    p.update(kw)
    return RandomForestClassifier(**p)


def choose_threshold(model, Xv, yv, target_fa):
    """Lowest attack-probability threshold whose benign false-alarm rate on validation is <= target_fa."""
    _, p_att = predict_with_threshold(model, Xv, 0.5)
    benign = (yv == "BENIGN").to_numpy()
    for thr in np.round(np.arange(0.30, 0.96, 0.05), 2):
        if (p_att[benign] >= thr).mean() <= target_fa:
            return float(thr)
    return 0.95


def choose_threshold_window(model, Xv, va, min_flagged=10, window_s=10, max_fa_windows=0, floor=0.5):
    """Rule fixed before any holdout was looked at for rf_v6 (see reports/rf_v5_findings.md): the sensor alerts per
    (destination, window) when >= min_flagged flows are flagged, so the threshold is judged the same way.
    Val flows are grouped by (capture, destination, window of their end time); a window with no attack flow is a
    benign window. Returns the lowest threshold >= floor whose benign windows on val raise <= max_fa_windows alerts."""
    _, p_att = predict_with_threshold(model, Xv, 0.5)
    w = pd.DataFrame({"cap": va["capture"].to_numpy(), "dst": va["dst_ip"].to_numpy(),
                      "win": (va["end"].to_numpy() // window_s).astype(np.int64),
                      "attack": (va["Label"] != "BENIGN").to_numpy(), "p": p_att})
    is_attack_win = w.groupby(["cap", "dst", "win"])["attack"].transform("any")
    b = w[~is_attack_win]
    scan = []
    for thr in np.round(np.arange(floor, 0.96, 0.05), 2):
        fa = int((b[b.p >= thr].groupby(["cap", "dst", "win"]).size() >= min_flagged).sum())
        scan.append({"threshold": float(thr), "benign_window_alerts": fa})
    ok = [r["threshold"] for r in scan if r["benign_window_alerts"] <= max_fa_windows]
    return (ok[0] if ok else 0.95), scan


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", default="data/processed/live_v4/flows.csv.gz")
    ap.add_argument("--profile", default="live_v4")
    ap.add_argument("--name", default="rf_v4")
    ap.add_argument("--cap", type=int, default=20000, help="max training rows per class")
    ap.add_argument("--target-fa", type=float, default=0.01, help="benign flow false-alarm rate for the threshold")
    ap.add_argument("--threshold-rule", choices=["window", "flow"], default="window",
                    help="window: benign (destination, 10 s) windows on val must raise no alert (rf_v6 on); "
                         "flow: benign flow false-alarm rate <= --target-fa (rf_v4, rf_v5)")
    ap.add_argument("--tune", action="store_true", help="tune one setting at a time on the val split")
    a = ap.parse_args(argv)
    prof_name, prof = profiles.get(a.profile)
    d = pd.read_csv(a.data, low_memory=False)
    if (d["split"] == "holdout").any():
        sys.exit("ERROR: the training file contains holdout rows; rebuild it with build_training_set.py")
    tr, va = d[d.split == "train"], d[d.split == "val"]
    tr = time_even_cap(tr, a.cap)
    Xt, yt = xy(tr)
    Xv, yv = xy(va)
    print("train rows per class:", yt.value_counts().to_dict())
    print("val rows per class:  ", yv.value_counts().to_dict())

    chosen, trials = {}, []
    if a.tune:
        for key, values in [("max_depth", [None, 24, 14]), ("min_samples_leaf", [1, 3, 10]),
                            ("class_weight", ["balanced_subsample", None])]:
            best = None
            for v in values:
                m = make_rf(**{**chosen, key: v}).fit(Xt, yt)
                r = evaluate(m, Xv, yv)
                trials.append({**chosen, key: v, "macro_f1": r["macro_f1"], "benign_fa": r["benign_false_alarm_rate"]})
                print("  ", trials[-1])
                score = (r["macro_f1"], -r["benign_false_alarm_rate"])
                if best is None or score > best[0]:
                    best = (score, v)
            chosen[key] = best[1]
    model = make_rf(**chosen).fit(Xt, yt)
    scan = None
    if a.threshold_rule == "window":
        thr, scan = choose_threshold_window(model, Xv, va)
        print("threshold scan (benign windows on val):", scan)
        rule = "lowest attack probability >= 0.5 with no alert from benign (destination, 10 s) windows on val (>= 10 flagged flows)"
    else:
        thr = choose_threshold(model, Xv, yv, a.target_fa)
        rule = f"lowest attack probability with benign flow false-alarm rate <= {a.target_fa} on val"
    val_argmax, val_thr = evaluate(model, Xv, yv), evaluate(model, Xv, yv, thr)
    print("validation (argmax):    ", {k: val_argmax[k] for k in ("macro_f1", "benign_false_alarm_rate", "attack_missed_rate", "attack_wrong_type_rate")})
    print(f"validation (threshold {thr}):", {k: val_thr[k] for k in ("macro_f1", "benign_false_alarm_rate", "attack_missed_rate", "attack_wrong_type_rate")})

    out = Path("models") / a.name
    out.mkdir(parents=True, exist_ok=True)
    import joblib
    joblib.dump({"model": model, "features": list(FEATURES)}, out / "model.joblib")
    data_sha = hashlib.sha256(Path(a.data).read_bytes()).hexdigest()
    manifest = Path("data/manifests/datasets.json")
    card = {
        "name": a.name, "algorithm": "RandomForestClassifier", "params": {**make_rf(**chosen).get_params(), "n_jobs": None},
        "features": list(FEATURES), "extraction_profile": {"name": prof_name, **prof},
        "classes": [str(c) for c in model.classes_], "threshold": thr,
        "threshold_rule": rule, "threshold_scan": scan,
        "training_data": {"file": a.data, "sha256": data_sha, "rows_train": int(len(tr)), "rows_val": int(len(va)),
                          "manifest": str(manifest),
                          "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest() if manifest.is_file() else None,
                          "split": "per capture: first 70% of its time = train, last 30% = val; holdout day 2018-11-03 not used"},
        "scikit_learn": sklearn.__version__,
        "model_sha256": hashlib.sha256((out / "model.joblib").read_bytes()).hexdigest(),
        "validation_metrics": {"argmax": val_argmax, "with_threshold": val_thr},
        "tuning_trials": trials,
    }
    (out / "model_card.json").write_text(json.dumps(card, indent=2, default=str) + "\n", encoding="utf-8")
    print("saved", out / "model.joblib", "and model_card.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
