"""usage: python cache_slice_features.py SLICE.pcap [more.pcap ...] [--out cache]
Extracts flows once with the production profile (V5, csv flags, round-us) and stores features + flow metadata as a pickle,
so several models can be compared on the same flows without re-reading the PCAP."""
import sys, warnings, time, pickle
from argparse import Namespace
from pathlib import Path
warnings.filterwarnings("ignore")
sys.path.insert(0, str(Path.cwd()))
import pandas as pd
import ids_core as core
import extract_flow_features_v5_modes as v5

args = [x for x in sys.argv[1:] if not x.startswith("--")]
out = Path(sys.argv[sys.argv.index("--out") + 1]) if "--out" in sys.argv else Path("cache")
if "--out" in sys.argv:
    args.remove(str(out))
out.mkdir(exist_ok=True)
core.configure_v5()
for p in args:
    t0 = time.time()
    flows, total, _ = v5.extract(p, Namespace(**core.PROFILE, flag_mode=core.FLAG_MODE))
    X = pd.DataFrame([v5.features_for(f, core.FLAG_MODE) for f in flows], columns=v5.FEATURES)
    meta = pd.DataFrame({"flow_id": [f.flow_id for f in flows], "src_ip": [f.source[0] for f in flows],
                         "dst_ip": [f.destination[0] for f in flows], "proto": [f.proto for f in flows],
                         "start": [f.first for f in flows], "end": [f.last for f in flows],
                         "packets": [len(f.all_len) for f in flows]})
    pickle.dump({"X": X, "meta": meta, "packets": total}, open(out / (Path(p).stem + ".pkl"), "wb"))
    print(f"{Path(p).name}: {total} packets, {len(flows)} flows, {time.time() - t0:.0f}s", flush=True)
