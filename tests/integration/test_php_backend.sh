#!/usr/bin/env bash
# End-to-end test of the PHP backend (SQLite DB for the test) + Flask /analyze forwarding. Run from project root:  bash tests/test_php_backend.sh
set -u
cd "$(dirname "$0")/../.."
export PYTHONPATH="$PWD/src${PYTHONPATH:+:$PYTHONPATH}"   # works with or without pip install -e .
T=$(mktemp -d); export DDOS_DB_DSN="sqlite:$T/t.db" DDOS_API_KEY=flaskkey DDOS_INGEST_KEY=ingestkey DDOS_FLASK_URL=http://127.0.0.1:5077
PASS=0; FAIL=0
ok(){ if [ "$2" = "$3" ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "FAIL: $1 (got '$2', want '$3')"; fi; }
php web/tools/init_db.php >/dev/null
DDOS_NEW_PASSWORD='AdminPass12345' php web/tools/create_user.php admin admin >/dev/null
DDOS_NEW_PASSWORD='ViewerPass12345' php web/tools/create_user.php viewer1 viewer >/dev/null
(DDOS_API_PORT=5077 python3 -W ignore -m ddos_sentry.api >$T/flask.log 2>&1 &) ; (php -S 127.0.0.1:8099 -t web >$T/php.log 2>&1 &)
for i in $(seq 1 40); do curl -s localhost:5077/health >/dev/null && curl -s localhost:8099/api/me.php >/dev/null && break; sleep 0.5; done
B=http://127.0.0.1:8099/api
code(){ curl -s -o /dev/null -w '%{http_code}' "$@"; }
J='-H Content-Type:application/json'
ok "me without login" "$(code $B/me.php)" 401
ok "bad password" "$(code -X POST $J -d '{"username":"admin","password":"nope"}' $B/login.php)" 401
R=$(curl -s -c $T/a.jar -X POST $J -d '{"username":"admin","password":"AdminPass12345"}' $B/login.php); CSRF=$(echo "$R" | python3 -c 'import sys,json;print(json.load(sys.stdin)["csrf"])')
ok "admin login" "$(echo "$R" | python3 -c 'import sys,json;print(json.load(sys.stdin)["user"]["role"])')" admin
R=$(curl -s -c $T/v.jar -X POST $J -d '{"username":"viewer1","password":"ViewerPass12345"}' $B/login.php); VCSRF=$(echo "$R" | python3 -c 'import sys,json;print(json.load(sys.stdin)["csrf"])')
# ingest requires the key and evidence
ok "ingest no key" "$(code -X POST $J -d '{}' $B/ingest.php)" 401
NOW=$(date +%s)
A='{"alerts":[{"window_start":'$NOW',"dst_ip":"192.168.50.4","attack_type":"NTP","family":"UDP reflection","type_confidence":0.99,"severity":"High","flagged":2500,"flows":2501,"share":0.99,"sources":1,"packets":90000,"type_mix":{"NTP":2490,"DNS":10},"model_version":"m.joblib"},
{"window_start":'$((NOW-5000))',"dst_ip":"192.168.50.1","attack_type":"Syn","family":"TCP SYN flood","type_confidence":0.97,"severity":"Medium","flagged":300,"flows":310,"model_version":"m.joblib"}],
"traffic":[{"ts":'$NOW',"pps":9000,"flows":2501,"flagged":2500}]}'
ok "ingest ok" "$(code -X POST $J -H 'X-Ingest-Key: ingestkey' -d "$A" $B/ingest.php)" 201
ok "ingest rejects alert without model_version" "$(code -X POST $J -H 'X-Ingest-Key: ingestkey' -d '{"alerts":[{"window_start":1,"dst_ip":"1.1.1.1","attack_type":"x","family":"y","type_confidence":1,"severity":"Low","flagged":5,"flows":5}]}' $B/ingest.php)" 400
ok "ingest rejects zero flagged" "$(code -X POST $J -H 'X-Ingest-Key: ingestkey' -d '{"alerts":[{"window_start":1,"dst_ip":"1.1.1.1","attack_type":"x","family":"y","type_confidence":1,"severity":"Low","flagged":0,"flows":5,"model_version":"m"}]}' $B/ingest.php)" 400
# listing / filters
ok "alerts total" "$(curl -s -b $T/a.jar $B/alerts.php | python3 -c 'import sys,json;print(json.load(sys.stdin)["total"])')" 2
ok "filter severity" "$(curl -s -b $T/a.jar "$B/alerts.php?severity=High" | python3 -c 'import sys,json;print(json.load(sys.stdin)["total"])')" 1
ok "search ip" "$(curl -s -b $T/a.jar "$B/alerts.php?q=192.168.50.1" | python3 -c 'import sys,json;print(json.load(sys.stdin)["total"])')" 1
ok "sql injection in filter harmless" "$(code -b $T/a.jar "$B/alerts.php?type=%27%20OR%201%3D1--")" 200
ok "alert detail mix" "$(curl -s -b $T/a.jar "$B/alerts.php?id=1" | python3 -c 'import sys,json;print(json.load(sys.stdin)["type_mix"]["NTP"])')" 2490
# stats
ok "stats under attack" "$(curl -s -b $T/a.jar $B/stats.php | python3 -c 'import sys,json;print(json.load(sys.stdin)["status"])')" "Under attack"
# role + csrf
ok "viewer cannot change status" "$(code -b $T/v.jar -X POST $J -H "X-CSRF-Token: $VCSRF" -d '{"id":1,"status":"Resolved"}' $B/alerts.php)" 403
ok "admin without csrf" "$(code -b $T/a.jar -X POST $J -d '{"id":1,"status":"Resolved"}' $B/alerts.php)" 403
ok "admin change status" "$(code -b $T/a.jar -X POST $J -H "X-CSRF-Token: $CSRF" -d '{"id":1,"status":"Acknowledged"}' $B/alerts.php)" 200
# settings
ok "settings invalid" "$(code -b $T/a.jar -X POST $J -H "X-CSRF-Token: $CSRF" -d '{"min_flagged":0}' $B/settings.php)" 400
ok "settings unknown key" "$(code -b $T/a.jar -X POST $J -H "X-CSRF-Token: $CSRF" -d '{"evil":1}' $B/settings.php)" 400
ok "settings medium>=high" "$(code -b $T/a.jar -X POST $J -H "X-CSRF-Token: $CSRF" -d '{"medium_at":5000}' $B/settings.php)" 400
ok "settings ok" "$(curl -s -b $T/a.jar -X POST $J -H "X-CSRF-Token: $CSRF" -d '{"min_flagged":5}' $B/settings.php | python3 -c 'import sys,json;print(json.load(sys.stdin)["settings"]["min_flagged"])')" 5
ok "viewer cannot change settings" "$(code -b $T/v.jar -X POST $J -H "X-CSRF-Token: $VCSRF" -d '{"min_flagged":1}' $B/settings.php)" 403
# reports + csv
ok "report totals" "$(curl -s -b $T/a.jar "$B/reports.php?from=$((NOW-9000))&to=$((NOW+10))" | python3 -c 'import sys,json;print(json.load(sys.stdin)["totals"]["alerts"])')" 2
ok "csv export" "$(curl -s -b $T/a.jar "$B/reports.php?from=$((NOW-9000))&to=$((NOW+10))&format=csv" | wc -l | tr -d ' ')" 3
# analyze via Flask (needs real features: take from the sample)
python3 - "$T" <<'PY'
import sys, json, numpy as np, pandas as pd
from ddos_sentry.features import extractor as v5
d = pd.read_csv("tests/fixtures/flows_sample.csv", low_memory=False); d.columns = [c.strip() for c in d.columns]
d = d.replace([np.inf, -np.inf], np.nan).dropna(subset=v5.FEATURES)
fl = d[d.Label == "NetBIOS"].head(60)[v5.FEATURES].to_dict("records")
for i, f in enumerate(fl): f.update(src_ip="172.16.0.5", dst_ip="192.168.50.4", end=2000.0 + i % 4)
json.dump({"flows": fl, "store": True}, open(sys.argv[1] + "/an.json", "w"))
PY
R=$(curl -s -b $T/a.jar -X POST $J -H "X-CSRF-Token: $CSRF" -d @$T/an.json $B/analyze.php)
ok "analyze alerts saved" "$(echo "$R" | python3 -c 'import sys,json;print(json.load(sys.stdin)["alerts_saved"])')" 1
ok "alerts total after analyze" "$(curl -s -b $T/a.jar $B/alerts.php | python3 -c 'import sys,json;print(json.load(sys.stdin)["total"])')" 3
ok "viewer cannot analyze" "$(code -b $T/v.jar -X POST $J -H "X-CSRF-Token: $VCSRF" -d @$T/an.json $B/analyze.php)" 403
# new endpoints: model info, users admin, report series
ok "model info online" "$(curl -s -b $T/a.jar $B/model.php | python3 -c 'import sys,json;d=json.load(sys.stdin);print(d["online"] and d["n_features"]==20)')" True
ok "model info needs login" "$(code $B/model.php)" 401
ok "reports series/by_day keys" "$(curl -s -b $T/a.jar "$B/reports.php?from=$((NOW-9000))&to=$((NOW+10))" | python3 -c 'import sys,json;d=json.load(sys.stdin);print("series" in d and "by_day" in d and sum(x["High"]+x["Medium"]+x["Low"] for x in d["by_day"])>=2)')" True
ok "viewer cannot list users" "$(code -b $T/v.jar $B/users.php)" 403
ok "admin lists users" "$(curl -s -b $T/a.jar $B/users.php | python3 -c 'import sys,json;print(len(json.load(sys.stdin)["users"]))')" 2
ok "user: short password" "$(code -b $T/a.jar -X POST $J -H "X-CSRF-Token: $CSRF" -d '{"username":"newuser","password":"short","role":"viewer"}' $B/users.php)" 400
ok "user: bad role" "$(code -b $T/a.jar -X POST $J -H "X-CSRF-Token: $CSRF" -d '{"username":"newuser","password":"LongEnough123","role":"root"}' $B/users.php)" 400
ok "user: create" "$(code -b $T/a.jar -X POST $J -H "X-CSRF-Token: $CSRF" -d '{"username":"newuser","password":"LongEnough123","role":"viewer"}' $B/users.php)" 201
ok "user: duplicate" "$(code -b $T/a.jar -X POST $J -H "X-CSRF-Token: $CSRF" -d '{"username":"newuser","password":"LongEnough123","role":"viewer"}' $B/users.php)" 409
ok "user: cannot delete self" "$(code -b $T/a.jar -X POST $J -H "X-CSRF-Token: $CSRF" -d '{"delete":"admin"}' $B/users.php)" 400
ok "user: delete other" "$(code -b $T/a.jar -X POST $J -H "X-CSRF-Token: $CSRF" -d '{"delete":"newuser"}' $B/users.php)" 200
for pg in login dashboard alerts reports settings; do ok "page $pg.html served" "$(code http://127.0.0.1:8099/$pg.html)" 200; done
ok "app.js served" "$(code http://127.0.0.1:8099/assets/app.js)" 200
ok "sensor_config needs key" "$(code $B/sensor_config.php)" 401
ok "sensor_config returns admin settings" "$(curl -s -H 'X-Ingest-Key: ingestkey' $B/sensor_config.php | python3 -c 'import sys,json;d=json.load(sys.stdin)["settings"];print(d["min_flagged"],d["monitoring_enabled"],"session_minutes" in d)')" "5 1 False"
# self-registration: pending until an admin approves
ok "register: short password" "$(code -X POST $J -d '{"username":"selfuser","password":"short"}' $B/register.php)" 400
ok "register: bad username" "$(code -X POST $J -d '{"username":"a b","password":"LongEnough123"}' $B/register.php)" 400
ok "register: ok" "$(code -X POST $J -d '{"username":"selfuser","password":"SelfPass12345"}' $B/register.php)" 201
ok "register: duplicate" "$(code -X POST $J -d '{"username":"selfuser","password":"SelfPass12345"}' $B/register.php)" 409
ok "register: cannot take existing admin name" "$(code -X POST $J -d '{"username":"admin","password":"SelfPass12345"}' $B/register.php)" 409
ok "pending account cannot log in" "$(code -X POST $J -d '{"username":"selfuser","password":"SelfPass12345"}' $B/login.php)" 403
ok "pending + wrong password is still 401 (no status leak)" "$(code -X POST $J -d '{"username":"selfuser","password":"wrongwrong1"}' $B/login.php)" 401
ok "registered role is viewer/pending" "$(curl -s -b $T/a.jar $B/users.php | python3 -c 'import sys,json;u=[x for x in json.load(sys.stdin)["users"] if x["username"]=="selfuser"][0];print(u["role"],u["status"])')" "viewer pending"
ok "viewer cannot approve" "$(code -b $T/v.jar -X POST $J -H "X-CSRF-Token: $VCSRF" -d '{"approve":"selfuser"}' $B/users.php)" 403
ok "approve unknown" "$(code -b $T/a.jar -X POST $J -H "X-CSRF-Token: $CSRF" -d '{"approve":"nobody"}' $B/users.php)" 404
ok "admin approves" "$(code -b $T/a.jar -X POST $J -H "X-CSRF-Token: $CSRF" -d '{"approve":"selfuser"}' $B/users.php)" 200
ok "approved account logs in as viewer" "$(curl -s -X POST $J -d '{"username":"selfuser","password":"SelfPass12345"}' $B/login.php | python3 -c 'import sys,json;print(json.load(sys.stdin)["user"]["role"])')" viewer
ok "register 2nd ok" "$(code -X POST $J -d '{"username":"self3","password":"SelfPass12345"}' $B/register.php)" 201
ok "register 3rd allowed in the hour" "$(code -X POST $J -d '{"username":"self4","password":"SelfPass12345"}' $B/register.php)" 201
ok "register rate limit (4th in the hour)" "$(code -X POST $J -d '{"username":"self5","password":"SelfPass12345"}' $B/register.php)" 429
ok "reject pending account (delete)" "$(code -b $T/a.jar -X POST $J -H "X-CSRF-Token: $CSRF" -d '{"delete":"self3"}' $B/users.php)" 200
ok "register page served" "$(code http://127.0.0.1:8099/register.html)" 200
# --- phase 6: incidents and sensor heartbeat ---
NOWI=$(date +%s)
INC='{"incidents":[{"incident_key":"abcdef0123456789","dst_ip":"192.168.56.10","family":"TCP SYN flood","start":'$NOWI',"end":'$((NOWI+20))',"windows":2,"peak_flagged":3000,"peak_severity":"High","attack_types":{"Syn":1,"SYN flood (rate rule)":1},"detectors":["rule","model"],"status":"open"}],"alerts":[{"window_start":'$NOWI',"dst_ip":"192.168.56.10","attack_type":"SYN flood (rate rule)","family":"TCP SYN flood","type_confidence":1,"severity":"High","flagged":3000,"flows":3000,"model_version":"rule:volumetric@1","detector":"rule","incident_key":"abcdef0123456789","type_mix":{"SYN without ACK":3000}},{"window_start":'$((NOWI+10))',"dst_ip":"192.168.56.10","attack_type":"Syn","family":"TCP SYN flood","type_confidence":0.99,"severity":"Medium","flagged":120,"flows":121,"model_version":"rf_v4@x","detector":"model","incident_key":"abcdef0123456789","type_mix":{"Syn":120}}]}'
R=$(curl -s -X POST $J -H 'X-Ingest-Key: ingestkey' -d "$INC" $B/ingest.php)
ok "ingest incident saved" "$(echo "$R" | python3 -c 'import sys,json;d=json.load(sys.stdin);print(d["incidents_saved"],d["alerts_saved"])')" "1 2"
ok "incident listed once" "$(curl -s -b $T/a.jar $B/incidents.php | python3 -c 'import sys,json;d=json.load(sys.stdin);print(d["total"],d["items"][0]["windows"],sorted(d["items"][0]["detectors"]))')" "1 2 ['model', 'rule']"
IID=$(curl -s -b $T/a.jar $B/incidents.php | python3 -c 'import sys,json;print(json.load(sys.stdin)["items"][0]["id"])')
ok "incident detail has its windows" "$(curl -s -b $T/a.jar "$B/incidents.php?id=$IID" | python3 -c 'import sys,json;d=json.load(sys.stdin);print(len(d["alerts"]),d["alerts"][0]["detector"])')" "2 rule"
UPD=$(echo "$INC" | python3 -c 'import sys,json;d=json.load(sys.stdin);i=d["incidents"][0];i.update(windows=5,status="closed");print(json.dumps({"incidents":[i]}))')
curl -s -o /dev/null -X POST $J -H 'X-Ingest-Key: ingestkey' -d "$UPD" $B/ingest.php
ok "incident update is an upsert" "$(curl -s -b $T/a.jar $B/incidents.php | python3 -c 'import sys,json;d=json.load(sys.stdin);print(d["total"],d["items"][0]["windows"],d["items"][0]["state"])')" "1 5 closed"
ok "bad incident key rejected" "$(code -X POST $J -H 'X-Ingest-Key: ingestkey' -d '{"incidents":[{"incident_key":"NOT-HEX","dst_ip":"1.1.1.1","family":"x","start":1,"end":2,"windows":1,"peak_flagged":1,"peak_severity":"Low"}]}' $B/ingest.php)" 400
ok "viewer cannot change incident" "$(code -b $T/v.jar -X POST $J -H "X-CSRF-Token: $VCSRF" -d '{"id":'$IID',"status":"Resolved"}' $B/incidents.php)" 403
ok "admin acknowledges incident" "$(code -b $T/a.jar -X POST $J -H "X-CSRF-Token: $CSRF" -d '{"id":'$IID',"status":"Acknowledged"}' $B/incidents.php)" 200
ok "heartbeat needs key" "$(code -X POST $J -d '{"sensor_id":"s1","model_version":"m"}' $B/heartbeat.php)" 401
ok "heartbeat ok" "$(code -X POST $J -H 'X-Ingest-Key: ingestkey' -d '{"sensor_id":"lab-pc","packets":10,"flows":3,"dropped":0,"evictions":0,"model_version":"rf_v4@x","profile":"live_v4","monitoring":true}' $B/heartbeat.php)" 201
ok "sensor online" "$(curl -s -b $T/a.jar $B/heartbeat.php | python3 -c 'import sys,json;d=json.load(sys.stdin);print(d["any_online"],d["sensors"][0]["sensor_id"])')" "True lab-pc"
php -r '$p=new PDO(getenv("DDOS_DB_DSN"));$p->exec("UPDATE sensor_status SET last_seen=last_seen-120");'
ok "sensor offline after 90 s" "$(curl -s -b $T/a.jar $B/heartbeat.php | python3 -c 'import sys,json;d=json.load(sys.stdin);print(d["any_online"],d["sensors"][0]["online"])')" "False False"
ok "heartbeat GET needs login" "$(code $B/heartbeat.php)" 401
pkill -f "ddos_sentry.api" ; sleep 1
ok "analyze fails closed when Flask is down" "$(code -b $T/a.jar -X POST $J -H "X-CSRF-Token: $CSRF" -d @$T/an.json $B/analyze.php)" 503
# logout invalidates
ok "logout" "$(code -b $T/a.jar -X POST $J -H "X-CSRF-Token: $CSRF" $B/logout.php)" 200
ok "after logout" "$(code -b $T/a.jar $B/me.php)" 401
# brute force limit
for i in 1 2 3 4 5; do code -X POST $J -d '{"username":"viewer1","password":"bad"}' $B/login.php >/dev/null; done
ok "lockout after 5 failures" "$(code -X POST $J -d '{"username":"viewer1","password":"ViewerPass12345"}' $B/login.php)" 429
pkill -f "php -S 127.0.0.1:8099"
echo "PASSED $PASS  FAILED $FAIL"; [ $FAIL -eq 0 ]
