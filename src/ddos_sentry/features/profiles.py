"""Named extraction profiles. A profile fixes every choice that changes the feature values, so the profile used to
build a model's training data is recorded in its model_card.json and the sensor must run with the same one.

cic_v3   imitates the CICDDoS2019 CSV (and its quirks) - what model v3 was trained on. Kept so v3 still runs.
live_v4  our own extractor without CSV imitation: real SYN/ACK counts, no doubled first packet, live-friendly
         timeouts (idle 20 s, active 10 s), RST closes a flow, single-packet flows are scored."""
import copy

PROFILES = {
    "cic_v3": dict(fin_mode="none", rst_mode="ignore", idle_timeout=120.0, active_timeout=None, payload_mode="scapy",
                   flag_mode="csv", round_us=True, first_packet_twice=True, min_packets=2),
    "live_v4": dict(fin_mode="none", rst_mode="close", idle_timeout=20.0, active_timeout=10.0, payload_mode="scapy",
                    flag_mode="count", round_us=True, first_packet_twice=False, min_packets=1),
}


def get(name_or_dict):
    """Profile by name (or a dict that is already a profile). Returns (name, dict)."""
    if isinstance(name_or_dict, dict):
        d = dict(name_or_dict)
        name = d.pop("name", "custom")
        base = copy.deepcopy(PROFILES.get(name, {}))
        base.update(d)
        return name, base
    if name_or_dict not in PROFILES:
        raise ValueError(f"unknown extraction profile {name_or_dict!r}; known: {sorted(PROFILES)}")
    return name_or_dict, copy.deepcopy(PROFILES[name_or_dict])


def from_config():
    from ddos_sentry import config
    cfg = config.load("extraction", {"profile": "cic_v3"})
    return get(cfg["profile"])
