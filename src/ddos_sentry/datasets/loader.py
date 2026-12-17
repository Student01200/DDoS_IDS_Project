import numpy as np
import pandas as pd
from ddos_sentry.schema import FEATURES_20, LABEL_MAP

def load_data(path, *, allow_portmap=False):
    df = pd.read_csv(path, low_memory=False, encoding="utf-8-sig")
    df.columns = df.columns.str.strip().str.lstrip("\ufeff")
    required = FEATURES_20 + ["Label"]
    missing = [x for x in required if x not in df.columns]
    if missing:
        raise ValueError(f"Missing columns: {missing}")
    labels = df["Label"].astype(str).str.strip()
    unknown = sorted(set(labels) - set(LABEL_MAP))
    if unknown:
        raise ValueError(f"Unknown labels: {unknown}")
    df["Label"] = labels.map(LABEL_MAP)
    if not allow_portmap and "Portmap" in set(df["Label"]):
        raise ValueError("Portmap is unseen; handle separately in external evaluation")
    for f in FEATURES_20:
        df[f] = pd.to_numeric(df[f], errors="coerce")
    df[FEATURES_20] = df[FEATURES_20].replace([np.inf, -np.inf], np.nan)
    return df

def audit_frame(df):
    result = {
        "rows": int(len(df)),
        "labels": {str(k):int(v) for k,v in df["Label"].value_counts().items()},
        "missing_cells": int(df[FEATURES_20].isna().sum().sum()),
        "missing_by_feature": {k:int(v) for k,v in df[FEATURES_20].isna().sum().items() if v},
        "exact_duplicate_feature_label_rows": int(df.duplicated(subset=FEATURES_20+["Label"]).sum()),
        "conflicting_feature_vectors": 0,
    }
    # Duplicate feature vectors with different labels are a potential ambiguity.
    distinct = df[FEATURES_20+["Label"]].drop_duplicates()
    counts = distinct.groupby(FEATURES_20, dropna=False, sort=False)["Label"].nunique()
    result["conflicting_feature_vectors"] = int((counts>1).sum())
    return result
