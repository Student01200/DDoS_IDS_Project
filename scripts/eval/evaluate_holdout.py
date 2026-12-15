"""One-time final evaluation; do not tune models using this output."""
import argparse,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
import joblib
from ddos_ids.data import load_data
from ddos_ids.metrics import metrics
p=argparse.ArgumentParser();p.add_argument("--model",required=True);p.add_argument("--input",required=True)
p.add_argument("--output",default="reports/final_holdout.json");a=p.parse_args()
bundle=joblib.load(a.model)
df=load_data(a.input,allow_portmap=True)
known=df[df.Label!="Portmap"].copy(); unseen=df[df.Label=="Portmap"].copy()
labels=bundle["labels"];pred=bundle["model"].predict(known[bundle["features"]])
result={"known_classes":metrics(known.Label,pred,labels=labels),"portmap_unseen":None}
if len(unseen):
    pred_unseen=bundle["model"].predict(unseen[bundle["features"]])
    result["portmap_unseen"]={"samples":len(unseen),"predicted_as_attack":int((pred_unseen!="BENIGN").sum()),
                               "predicted_as_benign":int((pred_unseen=="BENIGN").sum()),
                               "note":"Attack-vs-normal only; cannot measure Portmap type recognition."}
out=Path(a.output);out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(result,indent=2),encoding="utf-8")
print("Saved:",out)
