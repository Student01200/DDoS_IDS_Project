import argparse, json, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from ddos_ids.data import load_data, audit_frame
p=argparse.ArgumentParser();p.add_argument("--input",required=True);p.add_argument("--output",default="reports/data_audit.json")
a=p.parse_args(); df=load_data(a.input,allow_portmap=True); result=audit_frame(df)
out=Path(a.output);out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(result,indent=2),encoding="utf-8")
print(json.dumps(result,indent=2));print("Saved:",out)
