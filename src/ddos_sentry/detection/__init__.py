"""Detection: per-flow model scoring and 10-second window alerts.
`from ddos_sentry import detection as core` gives the names the old ids_core module had."""
from ddos_sentry.detection.detector import DEFAULT_MODEL, FLAG_MODE, PROFILE, Detector, configure_v5  # noqa: F401
from ddos_sentry.detection.windows import Settings, describe, severity, windows  # noqa: F401
from ddos_sentry.schema import FAMILY  # noqa: F401

__all__ = ["DEFAULT_MODEL", "FLAG_MODE", "PROFILE", "Detector", "configure_v5", "Settings", "describe", "severity",
           "windows", "FAMILY"]
