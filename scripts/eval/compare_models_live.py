"""usage: python compare_models_live.py MODEL_A.joblib MODEL_B.joblib [--cache cache]
Compares two models on cached slice flows through the production chain (flows -> model -> 10s windows -> family/confidence).
TRUTH = real traffic type of each slice (from PCAP payload signatures), not the dataset's time-based name."""
import sys, pickle, warnings
from pathlib import Path
warnings.filterwarnings("ignore")
sys.path.insert(0, str(Path.cwd()))
import numpy as np, pandas as pd, joblib
import ids_core as core

ATT = "172.16.0.5"
TRUTH = {  # slice -> (victim, real type or None if mixed/unseen, note)
 "slice_NetBIOS": ("192.168.50.4", "NetBIOS"), "slice_NetBIOS_b": ("192.168.50.4", "NetBIOS"),
 "slice_LDAP": ("192.168.50.4", "LDAP"), "slice_LDAP_b": ("192.168.50.4", "LDAP"),
 "slice_MSSQL": ("192.168.50.4", "MSSQL"), "slice_MSSQL_b": ("192.168.50.4", "MSSQL"),
 "slice_UDP": ("192.168.50.4", "SSDP"), "slice_UDP_b": ("192.168.50.4", "SSDP"),
 "slice_Syn": ("192.168.50.4", "Syn"), "slice_Syn_b": ("192.168.50.4", "Syn"),
 "slice_Portmap": ("192.168.50.4", "Portmap*"), "slice_Portmap_b": ("192.168.50.4", "Portmap*"),
 "slice_UDPLag": ("192.168.50.4", "mixed"), "slice_UDPLag_b": ("192.168.50.4", "mixed"),
 "dec_NTP": ("192.168.50.1", "NTP"), "dec_DNS": ("192.168.50.1", "NTP"), "dec_SNMP": ("192.168.50.1", "SNMP"),
 "dec_SSDP": ("192.168.50.1", "SSDP"), "dec_TFTP": ("192.168.50.1", "TFTP"), "dec_LDAP": ("192.168.50.1", "LDAP"),
 "dec_MSSQL": ("192.168.50.1", "MSSQL"), "dec_NetBIOS": ("192.168.50.1", "NetBIOS"), "dec_Syn": ("192.168.50.1", "Syn"),
 "dec_UDPLag": ("192.168.50.1", "UDPLag"), "dec_UDP": ("192.168.50.1", "mixed"),
}
BENIGN = ["slice_benign_quiet", "dec_benign", "normal_traffic_5min"]
cache = Path(sys.argv[sys.argv.index("--cache") + 1]) if "--cache" in sys.argv else Path("cache")
models = {}
for p in [a for a in sys.argv[1:] if a.endswith(".joblib")]:
    s = joblib.load(p); models[Path(p).stem] = (s["model"], list(s["features"]))
S = core.Settings()


def run(name, model, feats):
    c = pickle.load(open(cache / (name + ".pkl"), "rb"))
    X, m = c["X"], c["meta"].copy()
    ok = (m.packets >= 2).to_numpy()
    pred = np.array(["BENIGN"] * len(m), dtype=object)
    pred[ok] = model.predict(X[ok].replace([np.inf, -np.inf], np.nan).fillna(0)[feats])
    m["prediction"], m["scorable"] = pred, ok.astype(int)
    m["flagged"] = ((m.prediction != "BENIGN") & ok).astype(int)
    return m


rows = []
for name, (vic, truth) in TRUTH.items():
    if not (cache / (name + ".pkl")).exists():
        continue
    for mn, (mod, feats) in models.items():
        m = run(name, mod, feats)
        pair = ((m.src_ip == ATT) | (m.dst_ip == ATT)) & m.scorable.astype(bool)
        w, al = core.windows(m, S)
        top = al.sort_values("flagged", ascending=False).iloc[0] if len(al) else None
        n_alert_victim = int((al.dst_ip == vic).sum()) if len(al) else 0
        n_alert_other = int((al.dst_ip != vic).sum()) if len(al) else 0
        rows.append(dict(slice=name, truth=truth, model=mn, atk_flows=int(pair.sum()),
                         flagged=f"{m.flagged[pair].mean():.1%}" if pair.any() else "-",
                         exact=f"{(m.prediction[pair] == truth).mean():.1%}" if pair.any() and not truth.startswith(("mixed", "Portmap")) else "-",
                         alerts=n_alert_victim, other_alerts=n_alert_other,
                         top_alert=f"{top.attack_type} [{top.family}, conf {top.type_confidence}]" if top is not None else "NONE",
                         bg_flagged=f"{int(m.flagged[~pair].sum())}/{int((~pair & m.scorable.astype(bool)).sum())}"))
pd.set_option("display.width", 250); pd.set_option("display.max_colwidth", 60)
r = pd.DataFrame(rows)
for mn in models:
    print("\n########", mn); print(r[r.model == mn].drop(columns="model").to_string(index=False))
print("\n######## BENIGN captures (no attack present): flagged flows / scorable flows, alerts at T=10 and T=3")
for name in BENIGN:
    if not (cache / (name + ".pkl")).exists():
        continue
    for mn, (mod, feats) in models.items():
        m = run(name, mod, feats)
        _, a10 = core.windows(m, core.Settings(min_flagged=10)); _, a3 = core.windows(m, core.Settings(min_flagged=3))
        print(f"{name:22s} {mn:28s} flagged {int(m.flagged.sum())}/{int(m.scorable.sum())} ({m.flagged.sum()/max(1,m.scorable.sum()):.1%}) | alerts T=10: {len(a10)}  T=3: {len(a3)}")
