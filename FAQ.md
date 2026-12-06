# SentryRadio – Frequently Asked Questions (FAQ) & Technical Manual

Comprehensive reference for **SentryRadio (`dev.fzer0x.imsicatcherdetector2`) v1.0.0**.

---

## 1. Basics & IMSI Catcher Detection

### What is an IMSI Catcher (Stingray / Rogue Base Station) and how does SentryRadio detect it?
An IMSI Catcher is a fake cellular base station that impersonates a legitimate carrier tower to force nearby devices to connect. Once attached, it can capture your IMSI/IMEI, force a downgrade to unencrypted 2G (`A5/0`), send Silent SMS for location tracking, or intercept voice/SMS traffic.

SentryRadio combines multiple independent detection layers:
- **Real-time RIL / Telephony Xposed hooks:** Intercepts `A5/0` null ciphering, 2G/3G downgrades, Type-0 Silent SMS, and STK proactive commands directly inside `com.android.phone` and `com.android.stk`.
- **Cell Tower Verification:** Cross-checks serving and neighbor cells against BeaconDB, OpenCellID, and locally imported offline OpenCellID CSV dumps.
- **Physical RF Heuristics:** Timing Advance (TA) vs. GPS distance spoofing detection, sudden signal spikes, stationary cell changes, and neighbor list consistency checks.

### What do the Severity scores (1–10) mean?
- **1–3 (`INFO`):** Routine radio telemetry updates, normal handovers, and verified tower sightings.
- **4–6 (`MEDIUM / WARN`):** Suspicious RF behavior such as an unverified cell missing from public databases, unexpected LAC/TAC shifts, or minor signal anomalies.
- **7–8 (`HIGH`):** Active downgrade to legacy 2G/3G, suspicious neighbor list drop, STK proactive command, or Timing Advance vs. GPS mismatch.
- **9–10 (`CRITICAL`):** Unencrypted `A5/0` ciphering, Type-0 Silent SMS, blacklisted cell attachment, or correlated multi-vector IMSI Catcher signature.

### What is a Silent SMS (Type-0) and does SentryRadio block normal SMS?
A Silent SMS (3GPP TS 23.040 `TP-PID 0x40` / Type-0) is a specially crafted message that your phone silently acknowledges to the network without displaying any notification or inbox entry. Surveillance operators use it to confirm a device is active and pinpoint its serving cell.

SentryRadio's Xposed hook inspects the raw PDU `TP-PID` byte inside `InboundSmsHandler`: it **only** intercepts and alerts on Type-0 Silent SMS (`0x40`) while allowing normal SMS (`0x00`) through untouched.

### Why does SentryRadio monitor SIM Toolkit (STK) proactive commands?
Modern SIM cards run a JavaCard OS that can process Over-The-Air (OTA) binary SMS commands (e.g., Simjacker / WIBattack). Malicious STK proactive commands such as `PROVIDE LOCAL INFORMATION`, `SEND SHORT MESSAGE`, or `OPEN CHANNEL` can silently exfiltrate your Cell ID, IMEI, or GPS location. SentryRadio hooks `com.android.stk` via `StkHookDelegate` to detect and log suspicious STK proactive commands in real time.

---

## 2. RF Telemetry & 3GPP Decoding

### What do CID, eNodeB, gNodeB, PCI, LAC/TAC, and MCC/MNC mean?
- **MCC / MNC (PLMN):** Mobile Country Code & Mobile Network Code identifying country and carrier (e.g., `262/01` = Telekom DE).
- **CID / CI / NCI:** Unique Cell Identity within a PLMN.
  - LTE (28-bit `CI`): `eNodeB ID = CI >> 8`, `Sector = CI & 0xFF`.
  - 5G NR (36-bit `NCI`): `gNodeB ID = NCI >> 14`, `Sector = NCI & 0x3FFF`.
- **LAC / TAC:** Location Area Code (2G/3G) or Tracking Area Code (4G/5G) grouping towers for paging.
- **PCI:** Physical Cell ID (`0–503` in LTE, `0–1007` in 5G NR) used at the radio layer to separate adjacent sectors.

### How does the 3GPP EARFCN / NR-ARFCN Decoder work?
`RfTelemetryDecoder` converts LTE EARFCN (3GPP TS 36.101) and 5G NR-ARFCN (3GPP TS 38.104) numbers into the exact **3GPP Band** (e.g., `B3`, `B7`, `B20`, `n1`, `n28`, `n78`, `n258` mmWave), **Downlink Frequency (MHz)**, and **Duplex Mode (`FDD` / `TDD`)**. This helps identify impossible or out-of-band frequencies broadcast by misconfigured rogue towers.

### What is Timing Advance (TA) and how does TA-vs-GPS spoofing detection work?
Timing Advance measures the round-trip radio propagation time between your phone and the base station:
- **2G GSM:** `1 TA ≈ 554 m`
- **4G LTE:** `1 TA ≈ 78.12 m`
- **5G NR:** `~39–78 m` depending on subcarrier spacing

In the Tactical Map, SentryRadio compares your Haversine GPS distance to the tower's database coordinates against the physical TA distance. If a database tower is 5 km away while TA reports 150 m, the Cell ID is likely being spoofed nearby.

### What are RSRP/dBm, RSRQ, SINR, and Jitter σ in Analytics?
- **dBm / RSRP:** Received signal power (`-50 dBm` = very strong; `-110 dBm` = weak edge coverage). Sudden jumps to `> -55 dBm` indoors can indicate a nearby mobile catcher.
- **RSRQ:** Reference Signal Received Quality (`-3 dB` excellent to `-20 dB` congested/interfered).
- **SINR:** Signal-to-Interference-plus-Noise Ratio (higher is cleaner; `< 0 dB` suggests heavy interference or jamming).
- **Jitter σ:** Standard deviation of the live RSSI waveform in **Analytics → RF & LIVE**. High `σ` while stationary indicates unstable or spoofed RF power control.

---

## 3. Security Controls & Active Mitigation

### What does "BLOCK CELL" actually do? Does it block the cell inside the modem?
**Important technical note:** Standard Android and RIL APIs do **not** provide a hardware command to blacklist a single Cell ID inside the baseband firmware (cell selection is performed autonomously by the modem).

Here is what **BLOCK CELL** actually does in SentryRadio:
1. Marks the Cell ID as `BLOCKED` in both `cell_towers` and `local_cell_towers` (highlighted red on the Map and filterable in Audit/Settings).
2. Activates the live **Blacklist-Cell Watchdog** in `ForensicService`: whenever SIM 1 or SIM 2 registers on a blocked Cell ID, SentryRadio fires a **Severity-10 `ROGUE_TOWER_SUSPECTED` alert** and records a `BLACKLIST_CELL_DETACH` event.
3. If **Automatic Threat Mitigation** + **Root** are enabled, SentryRadio immediately triggers a **Modem Reset** (with a 60-second cooldown per Cell ID to prevent reset loops) to force a detach and re-selection.

### How does "Block GSM Registrations" protect against 2G downgrades?
2G/GSM lacks mutual authentication and uses broken encryption (`A5/1` or `A5/0`). When enabled, SentryRadio enforces protection on two layers:
- **Xposed Hook Layer:** Intercepts legacy 2G/3G service states and call downgrades inside `com.android.phone`.
- **Root / HAL Layer:** Applies NR/LTE-only allowed-network-type bitmasks via `cmd phone set-allowed-network-types-for-users`, sets `preferred_network_mode=14`, and runs `sentry-ctl --block-2g true`.

### What does "Reject A5/0 Cipher" do?
`A5/0` means zero radio encryption (cleartext voice & SMS). Enabling **Reject A5/0 Cipher** syncs the flag via `libxposed` `RemotePreferences` + HMAC-SHA256 IPC to `SentryHook` and sets `persist.radio.reject_a50=1` via Root/`sentry-ctl`.

### What is the difference between Panic Mode, Extended Panic Mode, and Recover All?
- **PANIC MODE:** Enables Airplane Mode (Android 9–16 via `cmd connectivity airplane-mode enable` & `settings`), disables Wi-Fi and Mobile Data, sets GSM/LTE block properties, stops `ril-daemon`, and applies eBPF `DROP` firewall rules (when the hardening module is installed).
- **EXTENDED PANIC MODE:** Additionally stops `telephony`, disables `rfkill` radio interfaces, and wipes transient RIL/radio temp caches.
- **RECOVER ALL:** Removes eBPF `DROP` rules, disables Airplane Mode, restores `rfkill`, restarts `ril-daemon` & `telephony`, re-enables Wi-Fi & Mobile Data, and restarts the modem.

### Does "Automatic Threat Mitigation" work without the Magisk module?
Yes. With the hardening module installed, `ForensicService` calls `sentry-ctl` (`--reset-radio`, `--panic`, `--panic-extended`). With Root only (no module), it falls back directly to Root shell mitigation (`cmd phone restart-modem` and `cmd connectivity airplane-mode enable`).

---

## 4. Xposed API 102 & Magisk Hardening Module

### Which Xposed scopes are required and why?
SentryRadio targets **libxposed API 102** (compatible with LSPosed / Vector API 100–102) and requires **7 scopes**:
1. `system` (`system_server` / `TelephonyRegistry`)
2. `android` (framework)
3. `com.android.phone` (RIL, ServiceState, InboundSmsHandler, PhoneCalls)
4. `com.android.providers.telephony` (SMS/MMS provider)
5. `com.android.stk` (SIM Toolkit proactive commands)
6. `com.android.settings` (radio settings)
7. `dev.fzer0x.imsicatcherdetector2` (self-hook verification & live IPC)

Tap **REQUEST SCOPE** in Settings to request missing scopes via `XposedService`, then reboot or tap **FORCE HOOK (RESTART)**.

### Why does Xposed show "Inactive" even after enabling the module?
SentryRadio uses strict live verification (no stale disk cache files): it checks both the active self-hook and a live HMAC-SHA256 `PING`/`PONG` round-trip with `com.android.phone` + `XposedService`. Ensure all 7 scopes are ticked in LSPosed/Vector Manager, reboot once, and run **Live Security Diagnostics** in the Status tab for details.

### What does the `sentry_radio_hardening` Magisk / KernelSU / APatch module add?
The companion module (`sentry_radio_hardening-v1.0.0.zip`) installs `sentry-ctl`, boot-time hardening (`service.sh`), and SELinux rules (`sepolicy.rule`). It unlocks eBPF (`xt_bpf`) Panic Mode filtering, extended baseband telemetry, Zero-Day CVE sync hooks, Geo-Fencing properties, RIL/dmesg Forensic Dumps (`/data/local/tmp/sentry_forensic_*`), and **VALIDATE PANIC & FIREWALL STATE**.

---

## 5. Maps, Offline Databases & Privacy

### How do I use SentryRadio 100% offline / air-gapped with OpenCellID?
1. Download a country/region `.csv` or `.csv.gz` dump from OpenCellID.
2. Open **Analytics → EXPORT & DB → OFFLINE OPENCELLID CSV IMPORTER**.
3. Select a radius filter (`25 km`, `50 km`, or `ALL`) and pick the file.
4. Optionally disable online BeaconDB/OpenCellID lookups in Settings for zero external requests.

### Why is a legitimate carrier tower marked as "Unverified / Missing in DB"?
Crowdsourced databases (BeaconDB, OpenCellID) do not yet contain every newly deployed 5G NR / LTE sector or indoor picocell. A single `Missing in DB` flag alone is not proof of an IMSI Catcher — always correlate it with 2G downgrades, `A5/0`, Silent SMS, or TA distance anomalies. You can toggle **Mark Fake-Cells** in the Security tab to control alert highlighting.

### Does SentryRadio upload my location, IMSI, or logs to any server?
No telemetry, IMSI, IMEI, or forensic logs are ever uploaded to the developer. External traffic only occurs if you enable BeaconDB/OpenCellID lookups (sends only MCC/MNC/LAC/CID), OpenStreetMap/OpenTopoMap tiles, or NVD CVE syncing. API keys are stored locally with Android Keystore `EncryptedSharedPreferences` (AES-256).

---

## 6. Forensic Export, Console & Diagnostics

### How do I open exported GSMTAP PCAP files in Wireshark?
SentryRadio exports Wireshark-native **GSMTAPv2-over-UDP PCAP** (`DLT_RAW`, valid IPv4 header checksum, UDP port `4729`). Open the `.pcap` file directly in Wireshark and apply the display filter `gsmtap`.

### What is the SHA-256 hash in exported JSON reports and Forensic Dossiers?
Every exported JSON report and copied Forensic Event Dossier includes a cryptographic `SHA-256` digest computed over the canonical payload to verify chain-of-custody and detect post-export tampering.

### How can I use the GeoJSON export?
The GeoJSON `FeatureCollection` contains all observed towers with coordinates, RAT, PLMN, LAC/TAC, PCI, dBm, TA, verification status, and blocklist flag. Import it directly into **QGIS**, **ATAK**, **geojson.io**, or **Google Earth Pro**.

### What does "Live Security Diagnostics" in the Status tab test?
It executes a real, in-memory 6-point self-test suite (writing zero fake records to your database or map):
1. Xposed API 102 / `XposedService` & live hook IPC
2. `BroadcastSecurityManager` HMAC-SHA256 tamper & replay rejection
3. `AnalyzeCellInconsistencyUseCase` detection engine
4. `InputValidator` bounds & sanitization
5. Hardware TEE / StrongBox Attestation
6. Root & `sentry-ctl --status` hardening module check
