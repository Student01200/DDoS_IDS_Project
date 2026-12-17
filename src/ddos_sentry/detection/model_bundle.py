"""Loads a model folder (models/<name>/model.joblib + model_card.json) and checks that the card matches the
extraction profile the caller runs with. A model trained on one profile gives wrong answers on another, so a
mismatch is an error, never a warning."""
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

import joblib

from ddos_sentry.features import profiles
from ddos_sentry.schema import FEATURES


class ModelCardError(ValueError):
    pass


@dataclass
class Bundle:
    model: object
    features: list
    profile_name: str
    profile: dict
    version: str                       # e.g. rf_v3@4142e0c9e832 - sent with every alert
    threshold: float | None = None     # attack-probability threshold; None = plain argmax
    card: dict = field(default_factory=dict)
    path: str = ""


def _paths(path):
    p = Path(path)
    if p.is_dir():
        p = p / "model.joblib"
    return p, p.with_name("model_card.json")


def version_of(model_path):
    p = Path(model_path)
    h = hashlib.sha256(p.read_bytes()).hexdigest()[:12]
    name = p.parent.name if p.name == "model.joblib" else p.name
    return f"{name}@{h}"


def load(path, expected_profile=None, require_card=True):
    """expected_profile: (name, dict) from profiles.get()/from_config(), or None to accept the card's profile."""
    model_path, card_path = _paths(path)
    if not model_path.is_file():
        raise FileNotFoundError(f"model file not found: {model_path}")
    saved = joblib.load(model_path)
    feats = list(saved["features"])
    if feats != FEATURES:
        raise ModelCardError("model feature list differs from ddos_sentry.schema.FEATURES")
    card = {}
    if card_path.is_file():
        card = json.loads(card_path.read_text(encoding="utf-8"))
    elif require_card:
        raise ModelCardError(f"{card_path} is missing: every model must ship its model card")
    if card:
        if list(card.get("features", [])) != FEATURES:
            raise ModelCardError("model_card.json features differ from the schema")
        sha = hashlib.sha256(model_path.read_bytes()).hexdigest()
        if card.get("model_sha256") and card["model_sha256"] != sha:
            raise ModelCardError("model.joblib does not match the checksum in its model card (file replaced?)")
        prof_name, prof = profiles.get(dict(card["extraction_profile"]))
    else:
        prof_name, prof = profiles.get("cic_v3")
    if expected_profile is not None:
        exp_name, exp = expected_profile
        if (exp_name, exp) != (prof_name, prof):
            raise ModelCardError(f"model was trained with extraction profile {prof_name!r} but the sensor is configured "
                                 f"for {exp_name!r} (config/extraction.yaml). Use a matching model or profile.")
    return Bundle(saved["model"], feats, prof_name, prof, version_of(model_path), card.get("threshold"), card,
                  str(model_path))
