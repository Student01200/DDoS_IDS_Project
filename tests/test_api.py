import os, sys
from pathlib import Path
import numpy as np, pandas as pd, pytest
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / "api"))
from app import create_app  # noqa: E402
import extract_flow_features_v5_modes as v5  # noqa: E402

KEY = "test-key"
H = {"X-API-Key": KEY}


@pytest.fixture(scope="module")
def client():
    return create_app(str(ROOT / "random_forest_v3.joblib"), KEY).test_client()


@pytest.fixture(scope="module")
def sample():
    d = pd.read_csv(ROOT / "external_test_sample.csv", low_memory=False)
    d.columns = [c.strip() for c in d.columns]
    d = d.replace([np.inf, -np.inf], np.nan).dropna(subset=v5.FEATURES)
    return d


def rows(d, n, label):
    return [dict(r) for r in d[d.Label == label].head(n)[v5.FEATURES].to_dict("records")]


def test_health_open_and_schema(client):
    r = client.get("/health").get_json()
    assert r["status"] == "ok" and r["features"] == v5.FEATURES and "BENIGN" in r["classes"] and len(r["sha256"]) == 64


def test_requires_key(client):
    assert client.post("/predict", json={"flows": [{}]}).status_code == 401
    assert client.post("/predict", json={"flows": [{}]}, headers={"X-API-Key": "x"}).status_code == 401


def test_predict_attack_and_normal(client, sample):
    a = client.post("/predict", json={"flows": rows(sample, 200, "NetBIOS")}, headers=H).get_json()
    assert sum(x["result"] == "Attack" for x in a["results"]) / 200 > 0.95
    assert {x["family"] for x in a["results"] if x["result"] == "Attack"} == {"UDP reflection"}
    b = client.post("/predict", json={"flows": rows(sample, 200, "BENIGN")}, headers=H).get_json()
    assert sum(x["result"] == "Normal" for x in b["results"]) / 200 > 0.9


def test_single_packet_flow_is_unscored(client, sample):
    f = rows(sample, 1, "NetBIOS")[0]
    f.update({"Total Fwd Packets": 1, "Total Backward Packets": 0, "id": "single"})
    r = client.post("/predict", json={"flows": [f]}, headers=H).get_json()["results"][0]
    assert r["result"] == "Unscored" and r["id"] == "single"


@pytest.mark.parametrize("mutate", ["missing", "nan", "text"])
def test_bad_input_is_400_not_a_guess(client, sample, mutate):
    f = rows(sample, 1, "Syn")[0]
    if mutate == "missing":
        del f["Flow Duration"]
    elif mutate == "nan":
        f["Flow Duration"] = float("nan")
    else:
        f["Flow Duration"] = "abc"
    r = client.post("/predict", json={"flows": [f]}, headers=H)
    assert r.status_code == 400 and "error" in r.get_json()


def test_bad_bodies(client):
    assert client.post("/predict", data="x", headers=H).status_code == 400
    assert client.post("/predict", json={"flows": []}, headers=H).status_code == 400


def _analyze_payload(d, n, label, dst):
    fl = rows(d, n, label)
    for i, f in enumerate(fl):
        f.update({"src_ip": "172.16.0.5", "dst_ip": dst, "end": 1000.0 + (i % 5)})
    return fl


def test_analyze_alert_needs_enough_flows(client, sample):
    big = client.post("/analyze", json={"flows": _analyze_payload(sample, 300, "NetBIOS", "192.168.50.4")}, headers=H).get_json()
    assert len(big["alerts"]) == 1 and big["alerts"][0]["attack_type"] and big["alerts"][0]["family"] == "UDP reflection"
    assert big["alerts"][0]["severity"] in ("Low", "Medium", "High")
    small = client.post("/analyze", json={"flows": _analyze_payload(sample, 3, "NetBIOS", "192.168.50.4")}, headers=H).get_json()
    assert small["alerts"] == []


def test_analyze_settings_and_validation(client, sample):
    p = {"flows": _analyze_payload(sample, 5, "NetBIOS", "192.168.50.4"), "settings": {"min_flagged": 3, "bogus": 1}}
    r = client.post("/analyze", json=p, headers=H).get_json()
    assert r["settings"]["min_flagged"] == 3 and len(r["alerts"]) == 1   # unknown settings ignored
    bad = {"flows": rows(sample, 2, "NetBIOS")}
    assert client.post("/analyze", json=bad, headers=H).status_code == 400   # missing src/dst/end


def test_refuses_to_start_without_key(monkeypatch):
    monkeypatch.delenv("DDOS_API_KEY", raising=False); monkeypatch.delenv("DDOS_API_DEV", raising=False)
    with pytest.raises(RuntimeError):
        create_app(str(ROOT / "random_forest_v3.joblib"), "")
