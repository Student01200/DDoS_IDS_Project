# 0002 A packet-rate rule beside the model (2026-12-15)

**Decision.** Count packets per destination and second before building flows; alert when the rate passes a fixed floor
(1000 pps) and the destination's rolling baseline (mean + 6 std) for 3 s.
**Why.** Spoofed floods make one-packet flows and a never-pausing flood is one long flow: the flow model either never
scores them or scores them late. The rule alerts in about 3 s.
**Consequences.** Rule alerts carry `rule:volumetric@1` as their version and are marked `[rule]`; they cannot tell
reflection from a plain UDP flood (ports scrambled in CICDDoS2019), so they join the model's incident by protocol group.
Floor and k must be calibrated on the 24 h benign capture.
