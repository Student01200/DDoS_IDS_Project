import joblib
import numpy as np
import pandas as pd

MODEL = "random_forest_20_features.joblib"
FEAT = "live_flow_features_v4.csv"
DIAG = "flow_diagnostics_v4.csv"
OUT = "flow_predictions_v4_report.csv"
SIX = [124, 186, 187, 188, 189, 190]

saved = joblib.load(MODEL)
model, feats = saved["model"], list(saved["features"])

feat = pd.read_csv(FEAT)
diag = pd.read_csv(DIAG)

# 1) structural checks
assert len(feat) == len(diag), f"row mismatch: {len(feat)} vs {len(diag)}"
missing = [c for c in feats if c not in feat.columns]
assert not missing, f"missing feature columns: {missing}"
print("Rows:", len(feat), "| same order as model features:",
      list(feat.columns) == feats)

X = feat[feats].apply(pd.to_numeric, errors="coerce")
arr = X.to_numpy(dtype=float)
print("Non-finite values in X:", int((~np.isfinite(arr)).sum()))
print("Duplicate Flow IDs:", int(diag["Flow ID"].duplicated().sum()))

# 2) predictions (row i of features <-> row i of diagnostics)
pred = model.predict(X)
proba = model.predict_proba(X)
classes = list(model.classes_)
top3 = []
for i in range(len(X)):
    idx = np.argsort(-proba[i])[:3]
    top3.append(", ".join(f"{classes[j]}:{proba[i, j]:.2f}" for j in idx))

rep = pd.concat(
    [diag.reset_index(drop=True), feat.reset_index(drop=True).add_prefix("F: ")],
    axis=1,
)
rep["Prediction"] = pred
rep["MaxProb"] = proba.max(axis=1).round(3)
rep["Top3"] = top3
rep["IsAttackPred"] = (rep["Prediction"] != "BENIGN").astype(int)
rep.to_csv(OUT, index=False)
print("Saved:", OUT)

# 3) summaries
print("\n=== PREDICTION COUNTS ===")
print(rep["Prediction"].value_counts().to_string())

print("\n=== END REASON x ATTACK-PREDICTED ===")
print(pd.crosstab(rep["End Reason"], rep["IsAttackPred"]).to_string())

print("\n=== PACKET COUNT BUCKET x PREDICTION ===")
bucket = pd.cut(rep["Packet Count"], [0, 1, 2, 5, 20, np.inf],
                labels=["1", "2", "3-5", "6-20", ">20"])
print(pd.crosstab(bucket, rep["Prediction"]).to_string())

print("\n=== ZERO-DURATION FLOWS x PREDICTION ===")
zero = rep["F: Flow Duration"] == 0
print(pd.crosstab(zero.rename("duration==0"), rep["Prediction"]).to_string())

print("\n=== PROTOCOL x PREDICTION ===")
print(pd.crosstab(rep["Protocol"], rep["Prediction"]).to_string())

show = ["Flow ID", "Source IP", "Source Port", "Destination IP",
        "Destination Port", "Protocol", "Packet Count", "TCP Flags",
        "End Reason", "F: Flow Duration", "Prediction", "MaxProb", "Top3"]
pd.set_option("display.width", 250)
pd.set_option("display.max_columns", 50)

print("\n=== ALL ATTACK-PREDICTED FLOWS ===")
print(rep.loc[rep["IsAttackPred"] == 1, show].to_string(index=False))

print("\n=== THE SIX FA FLOWS (lookup by 'Flow ID' column, NOT by row index) ===")
six = rep[rep["Flow ID"].isin(SIX)]
print(six[show].to_string(index=False))
print("\nFull features of the six flows:")
print(six[["Flow ID"] + [f"F: {f}" for f in feats]].T.to_string())
print("\nSix flows predicted as Syn:",
      int((six["Prediction"] == "Syn").sum()), "/", len(six))