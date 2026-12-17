# 0003 Split by capture and time, never by random rows (2026-12-15)

**Decision.** Day 2018-11-03 is a holdout evaluated once per frozen model. Inside the training day each capture is
split by time: first 70 % train, last 30 % validation.
**Why.** Flows from the same attack minute are near copies; a random split puts copies on both sides and inflates the
score. Each CICDDoS2019 attack has one capture, so a pure capture-level split would remove whole classes.
**Consequences.** Validation is harder than a random split and closer to new traffic; with lab captures added, whole
captures/days become the split unit.
