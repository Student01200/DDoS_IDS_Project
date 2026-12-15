# Running DDoS Sentry on Windows (XAMPP + Flask + sensor)

Project folder: `C:\xampp\htdocs\fullstack\Github_DDoS_IDS_Project`
Website: `http://localhost/fullstack/Github_DDoS_IDS_Project/web/`

Parts, started in this order: **XAMPP (Apache + MySQL)** -> **Flask detection API** -> **sensor** -> **browser**.
The MySQL path has been tested only through SQLite so far; the first run on XAMPP is the real test of `schema_mysql.sql`.

## A. One-time setup
1. Install **Npcap** (https://npcap.com; tick "WinPcap API-compatible mode") - needed only for live capture, not for the demo.
2. Open the **XAMPP Control Panel** and start **Apache** and **MySQL** (both turn green).
3. Check `web\config.local.php` exists (it holds the two secret keys; it is not committed to git and Apache refuses to serve it).
   If it is missing, copy `web\config.local.php.example` and replace both `CHANGE-ME` values with long random strings.
4. Double-click **`ops\windows\xampp_setup.bat`**. It does, in order: imports `web\sql\schema_mysql.sql`, upgrades an older database (`web\sql\upgrade_mysql.sql`: registration status, incidents, sensor heartbeat),
   installs the project as a Python package (`pip install -e .[dev]`), and asks for the
   administrator password (10+ characters; there is no default account).
5. Open the website and sign in as `admin`.

## B. Every time you use the system
| Window | What | How |
|---|---|---|
| XAMPP | Apache + MySQL running | Control Panel |
| 1 | Detection API (Flask) | double-click `ops\windows\start_flask.bat` (keep it open) |
| 2 | Sensor | `ops\windows\start_sensor.bat "<interface name>"` **as Administrator** - run it with no argument first to list the interfaces |
| browser | Website | `http://localhost/fullstack/Github_DDoS_IDS_Project/web/` |

### Demo without a real attack
Double-click **`ops\windows\demo_replay.bat`** (or `ops\windows\demo_replay.bat dec_Syn.pcap`). It replays a capture through the same sensor code,
shifted to "now", so the dashboard shows it as recent traffic. Alerts appear after about 30 s of capture time.

## C. Users
- New people use **Create an account** on the login page. Their account is `pending` and cannot sign in until the administrator
  approves it in **Settings -> Admin Access Control** (Approve / Reject). The administrator can also add users there directly.
- Limits: 3 registration requests per IP per hour, at most 20 pending accounts.

## D. Settings and behaviour
- Window, alert threshold, severity limits, type-confidence and the monitoring on/off switch are in the web **Settings** page;
  the sensor re-reads them every 30 s.
- The sensor scores a flow only after it was quiet for 20 s (`--quiet-s`): with 2 s a benign slice produced a false alarm, with
  10 s or more it did not. So an alert appears about window + quiet (about 30 s) after an attack starts.
- If the website is unreachable the sensor keeps alerts in `sensor_spool.jsonl` and re-sends them; a batch the backend rejects
  goes to `sensor_spool.jsonl.rejected`.
- The sensor sees only traffic that reaches the chosen network card. To watch a server, run it on that machine or on a mirrored
  (SPAN) port.

## E. Security notes for this layout
The project lives inside `htdocs`, so Apache could serve every file in it (datasets, models, `.git`). Therefore the root has a
`.htaccess` that denies everything, `web\.htaccess` re-opens only the website, and `web\lib`, `web\tools`, `web\sql` are denied
again. This relies on XAMPP's default `AllowOverride All`. Check: `http://localhost/fullstack/Github_DDoS_IDS_Project/pyproject.toml`
must answer **403 Forbidden**. If it downloads the file, `.htaccess` is being ignored: either move the project out of `htdocs`
and point an Apache `Alias` at its `web` folder, or set `AllowOverride All` for htdocs in `C:\xampp\apache\conf\httpd.conf`.

## F. If something does not work
| Symptom | Likely cause / fix |
|---|---|
| `ops\windows\xampp_setup.bat`: "could not import the schema" | MySQL is not started in the XAMPP Control Panel |
| Login page says "Server unreachable" | Apache not started, or wrong folder in the URL |
| Settings -> Model Parameters says Flask offline | `ops\windows\start_flask.bat` is not running, or `flask_key` differs between Flask and `config.local.php` (the bat reads it from the file, so re-run it after editing) |
| `ops\windows\start_sensor.bat`: "capture could not start" | Npcap not installed, or the window is not running as Administrator |
| Sensor: "backend error 401" | `ingest_key` mismatch - the bat reads it from `web\config.local.php` |
| Dashboard empty although the sensor runs | No TCP/UDP traffic on that interface; use the demo, or pick another interface |
| Database created by an older version (no Incidents card, "Sensor: -" never changes) | run `ops\windows\db_upgrade.bat` once (safe to repeat) |
| Sensor says "the model cannot be used" | the model card does not match `config\extraction.yaml` (model v3 needs `profile: cic_v3`, model v4 needs `profile: live_v4`) |

## G. What changed with the completion plan (Dec 2026)

- Python code is a package in `src/ddos_sentry`; the `.bat` files are in `ops\windows` and call
  `python -m ddos_sentry.sensor` / `python -m ddos_sentry.api`. Existing installations: run `ops\windows\db_upgrade.bat`
  once and `python -m pip install -e .[dev]` once.
- The dashboard shows **Incidents** (consecutive alert windows of one attack) and whether the **sensor is online**
  (heartbeat every 30 s, "offline" after 90 s).
- A packet-rate rule now catches spoofed floods and single-flow floods; its alerts are marked `[rule]`.
- Models live in `models\<name>\model.joblib` with a `model_card.json`. The default is still `rf_v3`.
  To switch to `rf_v4`: set `profile: live_v4` in `config\extraction.yaml` and `model: models/rf_v4/model.joblib` in
  `config\sensor.yaml` (and `DDOS_MODEL` in `start_flask.bat`). The sensor refuses a model whose card does not match.
- Optional: serve only `web\` through an Apache Alias (`ops\windows\httpd-ddos-sentry.conf`).
