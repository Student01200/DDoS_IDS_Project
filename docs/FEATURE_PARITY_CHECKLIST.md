# Feature parity acceptance checklist

Reference: dataset feature generator and its exact version must be established before asserting compatibility.

| Check | Expected evidence |
|---|---|
| Packet length definition | Reference-vs-custom value for TCP SYN, TCP payload, UDP payload |
| Direction | First observed packet and reverse packet assigned identically |
| Time units | Flow Duration and IAT measured in microseconds consistently |
| Zero-duration | Defined handling of packets/s and infinite rates |
| Std deviation | Match sample/population convention for each feature |
| TCP flags | Match SYN/ACK counters and direction semantics |
| Flow lifecycle | Match inactivity timeout, termination, split/flush |
| Missing data | Identical column ordering and numeric imputation policy |
| Bidirectional | 5-tuple reverse mapping and ports/protocol validated |
| Final gate | 20-column parity report within documented tolerances |

**Important:** Matching feature names does not prove matching values. Do not claim real-time model performance before this checklist is complete.
