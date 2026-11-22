"""Fair baseline: same 20 features, same split, same train-only imputer.
SVM uses a documented train-only subset for resource control; comparison is
therefore conditional on that budget. Do not use external test for selection.
"""
import argparse,json,sys,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
import joblib
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.neighbors import KNeighborsClassifier
from sklearn.svm import SVC
from ddos_ids.schema import FEATURES_20
from ddos_ids.data import load_data,audit_frame
from ddos_ids.metrics import metrics
p=argparse.ArgumentParser()
p.add_argument("--input",required=True)
p.add_argument("--models",nargs="+",choices=["dt","rf","knn","svm"],default=["dt","rf","knn","svm"])
p.add_argument("--svm-max-per-class",type=int,default=2000)
p.add_argument("--output-dir",default="reports/baseline")
a=p.parse_args(); out=Path(a.output_dir);out.mkdir(parents=True,exist_ok=True)
df=load_data(a.input)
print("DATA AUDIT:",json.dumps(audit_frame(df),indent=2),flush=True)
# Random stratified split is a preliminary baseline, NOT leakage-safe group/day validation.
train,val=train_test_split(df,test_size=.2,random_state=42,stratify=df["Label"])
labels=sorted(df["Label"].unique().tolist())
X_val=val[FEATURES_20];y_val=val["Label"]
results={}
for name in a.models:
    subset=train
    if name=="svm":
        subset=pd.concat([g.sample(n=min(len(g),a.svm_max_per_class),random_state=42)
                          for _,g in train.groupby("Label")])
    estimator={
      "dt":DecisionTreeClassifier(max_depth=15,min_samples_leaf=5,random_state=42),
      "rf":RandomForestClassifier(n_estimators=100,max_depth=15,min_samples_leaf=5,random_state=42,n_jobs=2),
      "knn":KNeighborsClassifier(n_neighbors=5,weights="distance",n_jobs=2),
      "svm":SVC(kernel="rbf",C=1.0,gamma="scale",cache_size=500),
    }[name]
    steps=[("imputer",SimpleImputer(strategy="median"))]
    if name in {"knn","svm"}:steps.append(("scaler",StandardScaler()))
    steps.append(("classifier",estimator));model=Pipeline(steps)
    start=time.monotonic();model.fit(subset[FEATURES_20],subset["Label"])
    seconds=round(time.monotonic()-start,2)
    pred=model.predict(X_val);report=metrics(y_val,pred,labels=labels)
    report.update({"train_rows":len(subset),"validation_rows":len(val),"fit_seconds":seconds,
                   "split":"stratified random 80/20; preliminary only","features":FEATURES_20,
                   "svm_budget_note":"SVM trained on a subset" if name=="svm" else None})
    results[name]=report
    (out/f"{name}_metrics.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
    joblib.dump({"model":model,"features":FEATURES_20,"labels":labels,"experiment":"preliminary_baseline"},out/f"{name}_model.joblib")
    print(name,"binary_recall",round(report["binary_recall"],4),"macro_f1",round(report["multiclass_macro_f1"],4),flush=True)
summary=pd.DataFrame([{"model":name,"train_rows":r["train_rows"],"fit_seconds":r["fit_seconds"],
                       "macro_f1":r["multiclass_macro_f1"],"binary_recall":r["binary_recall"],
                       "binary_precision":r["binary_precision"]} for name,r in results.items()])
summary.to_csv(out/"summary.csv",index=False)
print("Saved:",out)
