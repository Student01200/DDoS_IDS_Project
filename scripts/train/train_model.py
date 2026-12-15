"""Thin wrapper: python scripts/train/train_model.py --data data/processed/live_v4/flows.csv.gz --name rf_v4 --tune
(same as the ddos-train command). Model v3 is reproduced by train_v3_legacy.py."""
from ddos_sentry.training import main

raise SystemExit(main())
