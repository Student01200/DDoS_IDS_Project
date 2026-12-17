# Live lab (phase 5)

All attacks run on an isolated host-only network of machines we own. **Never** against the university network or a
public address. `scripts/lab/attacks.sh` refuses targets outside host-only ranges and refuses to run while the VM has
a default route.

1. VirtualBox → File → Tools → Network → create a host-only network (e.g. 192.168.56.0/24), DHCP off.
2. Attacker VM (Linux): adapter 1 = host-only only; `sudo apt install hping3 slowhttptest`.
3. Replay VM (Linux): host-only only; `sudo apt install tcpreplay`.
4. Victim = the Windows PC: XAMPP, Flask, and `ops\windows\start_sensor.bat "<host-only adapter>"` as Administrator.
5. Benign: `python scripts/lab/capture_benign.py --iface "<adapter>" --hours 24 --out data/raw/lab_benign` while using
   the PC normally (browse, stream, download). Add the files to `data/manifests/datasets.json` (method `benign`).
6. Attacks (attacker VM), 2-5 minutes each, dashboard open, screen recorded:
   `sudo bash scripts/lab/attacks.sh 192.168.56.10 syn 180` · `syn-spoofed` · `udp` · `slowhttp`
7. Reflection types are only replayed (they need open servers on the internet):
   `tcprewrite --dstipmap=0.0.0.0/0:192.168.56.10/32 --enet-dmac=<victim MAC> -i dec_LDAP.pcap -o lab_LDAP.pcap`
   then `sudo tcpreplay -i eth1 --mbps 50 lab_LDAP.pcap`
8. After each run: `python scripts/lab/lab_run_report.py --db-dsn "mysql:host=127.0.0.1;dbname=ddos_sentry"
   --start <start time from lab_runs.log> --attack syn-spoofed --expected "TCP SYN flood" --victim 192.168.56.10`
   → `reports/lab_runs.csv` (latency, family, drops).

Done when every lab attack is one incident with the right family, latency and drops are recorded, and the 24 h benign
run meets the target agreed with the supervisor.
