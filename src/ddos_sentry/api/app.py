"""DDoS Sentry - Flask REST API (Python side of the system described in the project plan).
The PHP backend sends POST requests with flow features; this service runs the saved Random Forest and returns JSON.

Endpoints
  GET  /health    model name, checksum, feature schema check, classes            (no key needed)
  POST /predict   {"flows":[{<20 features>, "id":optional}, ...]}  ->  per flow: result Normal|Attack|Unscored,
                  attack_type, family, confidence
  POST /analyze   {"flows":[{<20 features>, "src_ip", "dst_ip", "end"(epoch s)}], "settings":{optional}}  ->
                  10-second windows per destination + alerts with attack type / family / type confidence / severity
Security: every POST needs the header  X-API-Key  equal to env DDOS_API_KEY (fail closed: the service refuses to
start without a key unless DDOS_API_DEV=1). Run:  DDOS_API_KEY=... DDOS_MODEL=models/rf_v3/model.joblib python -m ddos_sentry.api
Design rules kept from the project: flows with < 2 packets are NOT scored (they were not in training data) and are
reported as 'Unscored'; non-finite or missing features give HTTP 400 (no fabricated prediction)."""
import hashlib
import hmac
import os
from pathlib import Path

import numpy as np
import pandas as pd
from flask import Flask, jsonify, request

from ddos_sentry import detection as core
from ddos_sentry.detection import model_bundle
from ddos_sentry.features import profiles

MAX_FLOWS = 20000


def load_model(path):
    """Same loader as the sensor: model + model card, checked against config/extraction.yaml."""
    b = model_bundle.load(path, expected_profile=profiles.from_config())
    sha = hashlib.sha256(Path(b.path).read_bytes()).hexdigest()
    return b, sha


def create_app(model_path=None, api_key=None):
    model_path = model_path or os.environ.get("DDOS_MODEL", core.DEFAULT_MODEL)
    api_key = api_key if api_key is not None else os.environ.get("DDOS_API_KEY", "")
    if not api_key and os.environ.get("DDOS_API_DEV") != "1":
        raise RuntimeError("DDOS_API_KEY is not set (set it, or DDOS_API_DEV=1 for local development only)")
    bundle, sha = load_model(model_path)
    model, feats = bundle.model, bundle.features
    det = core.Detector(bundle)
    min_packets = bundle.profile.get("min_packets", 2)
    app = Flask(__name__)
    app.config["MODEL_INFO"] = {"file": bundle.version, "sha256": sha, "features": feats,
                                "classes": [str(c) for c in model.classes_], "extraction_profile": bundle.profile_name,
                                "threshold": bundle.threshold}

    def authorised():
        if not api_key:
            return True
        return hmac.compare_digest(request.headers.get("X-API-Key", ""), api_key)

    def parse_flows():
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or not isinstance(body.get("flows"), list):
            return None, (jsonify(error="body must be JSON: {\"flows\": [ ... ]}"), 400)
        flows = body["flows"]
        if not flows or len(flows) > MAX_FLOWS:
            return None, (jsonify(error=f"flows must contain 1..{MAX_FLOWS} items"), 400)
        try:
            X = pd.DataFrame([{k: float(f[k]) for k in feats} for f in flows], columns=feats)
        except (KeyError, TypeError, ValueError) as e:
            return None, (jsonify(error=f"each flow needs all {len(feats)} numeric features; problem: {e}"), 400)
        if not np.isfinite(X.to_numpy()).all():
            return None, (jsonify(error="non-finite feature value (NaN/Infinity) in request"), 400)
        return (flows, X, body), None

    def score(X):
        packets = (X["Total Fwd Packets"] + X["Total Backward Packets"]).to_numpy()
        ok = packets >= min_packets
        pred = np.array(["BENIGN"] * len(X), dtype=object)
        conf = np.zeros(len(X))
        if ok.any():
            proba = model.predict_proba(X.loc[ok, feats])
            pred[ok] = det._predict(X.loc[ok, feats])[0]
            conf[ok] = proba.max(axis=1)
        return pred, conf, ok, packets

    @app.get("/health")
    def health():
        return jsonify(status="ok", **app.config["MODEL_INFO"])

    @app.post("/predict")
    def predict():
        if not authorised():
            return jsonify(error="unauthorised"), 401
        parsed, err = parse_flows()
        if err:
            return err
        flows, X, _ = parsed
        pred, conf, ok, _ = score(X)
        out = []
        for i, f in enumerate(flows):
            if not ok[i]:
                out.append({"id": f.get("id"), "result": "Unscored", "reason": f"fewer than {min_packets} packets"})
                continue
            attack = pred[i] != "BENIGN"
            out.append({"id": f.get("id"), "result": "Attack" if attack else "Normal",
                        "attack_type": pred[i] if attack else None,
                        "family": core.FAMILY.get(pred[i], "Other") if attack else None,
                        "confidence": round(float(conf[i]), 4)})
        return jsonify(model=app.config["MODEL_INFO"]["file"], count=len(out), results=out)

    @app.post("/analyze")
    def analyze():
        if not authorised():
            return jsonify(error="unauthorised"), 401
        parsed, err = parse_flows()
        if err:
            return err
        flows, X, body = parsed
        try:
            meta = pd.DataFrame({"src_ip": [str(f["src_ip"]) for f in flows], "dst_ip": [str(f["dst_ip"]) for f in flows],
                                 "end": [float(f["end"]) for f in flows]})
        except (KeyError, TypeError, ValueError) as e:
            return jsonify(error=f"each flow needs src_ip, dst_ip, end (epoch seconds); problem: {e}"), 400
        if not np.isfinite(meta["end"].to_numpy()).all():
            return jsonify(error="non-finite 'end' timestamp"), 400
        pred, conf, ok, packets = score(X)
        meta["prediction"], meta["scorable"], meta["packets"] = pred, ok.astype(int), packets
        meta["flagged"] = ((meta.prediction != "BENIGN") & ok).astype(int)
        st = body.get("settings") or {}
        allowed = {k: v for k, v in st.items() if k in core.Settings.__dataclass_fields__}
        try:
            settings = core.Settings(**allowed)
        except TypeError as e:
            return jsonify(error=str(e)), 400
        w, alerts = core.windows(meta, settings)
        return jsonify(model=app.config["MODEL_INFO"]["file"], flows=len(meta), scored=int(ok.sum()),
                       flagged=int(meta.flagged.sum()), settings=settings.__dict__,
                       windows=w.to_dict("records") if len(w) else [],
                       alerts=alerts.to_dict("records") if len(alerts) else [])

    return app


def main():
    host = os.environ.get("DDOS_API_HOST", "127.0.0.1")
    create_app().run(host=host, port=int(os.environ.get("DDOS_API_PORT", "5000")))


if __name__ == "__main__":
    main()
