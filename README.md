<p align="center">
  <img src="https://raw.githubusercontent.com/arxhr007/wifistrike/main/img/logo.svg" width="200" height="200" alt="WiFiStrike Logo">
</p>

# WiFiStrike

<p align="center">
  <a href="#"><img alt="WiFiStrike Forks" src="https://img.shields.io/github/forks/arxhr007/wifistrike?style=for-the-badge"></a>
  <a href="#"><img alt="WiFiStrike Last Commit" src="https://img.shields.io/github/last-commit/arxhr007/wifistrike/main?color=green&style=for-the-badge"></a>
  <a href="#"><img alt="WiFiStrike Stars" src="https://img.shields.io/github/stars/arxhr007/wifistrike?style=for-the-badge&color=red"></a>
  <a href="#"><img alt="WiFiStrike License" src="https://img.shields.io/github/license/arxhr007/wifistrike?color=orange&style=for-the-badge"></a>
  <a href="https://github.com/arxhr007/wifistrike/issues"><img alt="WiFiStrike Issues" src="https://img.shields.io/github/issues/arxhr007/wifistrike?color=purple&style=for-the-badge"></a>
</p>

<h3 align="center">A reproducible research instrument for studying IEEE 802.11 deauthentication and Protected Management Frames (PMF / 802.11w)</h3>

---

## 📄 Abstract

WiFiStrike is a small, dependency-light, **pure-Python research instrument**
for studying the IEEE 802.11 deauthentication/disassociation mechanism and the
protection that 802.11w (Protected Management Frames, PMF) provides against it.
It builds and transmits standard 802.11 management frames with
[Scapy](https://scapy.net/) so that researchers, students, and network
defenders can observe — in a controlled lab — *why* unprotected management
frames are forgeable, *how* a deauthentication-based denial of service behaves
at the frame level, and *whether* a given access point and its clients actually
enforce PMF. It is deliberately readable rather than optimised: the goal is to
make the underlying protocol behaviour legible, measurable, and reproducible,
not to provide an operational attack tool.

This repository is published for **education, authorized security assessment,
and defensive research**. See [Scope & Ethics](#️-scope--ethics) and
[SECURITY.md](SECURITY.md) before running it against anything.

## ❓ Research Questions

The project is organised around questions a student or practitioner can answer
empirically in an isolated lab:

1. **Forgeability.** Why can a third party on the same channel craft a
   `Deauth`/`Disassoc` frame that a client accepts as genuine, in the absence of
   PMF?
2. **Impact.** How does connectivity for a target client — and for *all* clients
   on a BSSID under a broadcast frame — degrade as a function of frame rate and
   reason code?
3. **Defence effectiveness.** When 802.11w/PMF (and by extension WPA3, which
   mandates it) is enabled, how does the client's response to the same forged
   frames change? Can you empirically confirm whether a network you administer
   is actually enforcing PMF?
4. **Detectability.** What does the attack look like to a WIDS/WIPS or to a
   passive `tcpdump`/Wireshark capture, and how quickly is it flagged?

## 🔭 Overview

WiFiStrike reimplements the relevant parts of the classic airmon/airodump/
aireplay workflow in a single, auditable Python script so the protocol
mechanics are visible in source rather than hidden behind a C toolchain. It
provides:

- 🔍 Automatic monitor-mode interface detection
- 📡 Passive access-point discovery (BSSID, SSID, channel, signal, crypto)
- 👥 Associated-client discovery for a chosen BSSID
- 🧪 Targeted and broadcast deauthentication frame generation (the object of
  study)
- 📊 Signal-strength observation
- 🖥️ A clear, structured command-line interface intended for teaching and
  measurement

Each deauthentication frame is produced by a small, **side-effect-free builder
function** (`build_deauth_frame` / `build_deauth_all_frame`) so the exact frame
can be inspected and unit-tested without transmitting anything — see
[Reproducibility](#-reproducibility--offline-verification).

## 🧰 Why a pure-Python reference implementation?

For a *research* instrument, a transparent single-file implementation has
advantages over an opaque production toolchain. These are reproducibility and
pedagogy benefits, not a claim that this is a better operational attack tool:

- **Auditable**: the full behaviour is a few hundred lines of readable Python —
  every frame field is visible at its construction site.
- **Minimal dependencies**: no external C toolchain, so the experiment is easy
  to stand up identically across machines and CI.
- **Testable logic**: frame construction and parsing are pure functions covered
  by offline unit tests (no radio required).
- **Portable**: runs across Linux distributions with the same code path.
- **Instrumentable**: easy to annotate, log, or extend to record measurements
  for a write-up.

## ⚠️ Disclaimer

**This project is provided for EDUCATIONAL AND RESEARCH PURPOSES ONLY.**

WiFiStrike is intended for network administrators, students, and security
researchers to study and test **their own** networks, or networks they are
**explicitly authorized** to test, in a controlled environment. Transmitting
deauthentication frames at networks without explicit, documented permission is
illegal in most jurisdictions and unethical. The author accepts **no
responsibility** for misuse.

See [SECURITY.md](SECURITY.md) for authorized-use scenarios, the real-world
impact of deauthentication, a controlled lab-testing procedure, and how to
report vulnerabilities in the tool itself.

## 🛡️ Scope & Ethics

This repository is published as a **dual-use security research and education**
project. It does not host, deliver, or automate attacks against third parties;
it is source code intended for use by the owner of a network, or by testers
with **explicit written authorization**, in a controlled environment.

- Permitted uses, legal notices, and a controlled lab procedure are documented
  in [SECURITY.md](SECURITY.md).
- Running this tool against networks you do not own or lack written permission
  to test is illegal in most jurisdictions and is **not** endorsed or supported.
- Academic use involving shared networks or human subjects should go through the
  relevant ethics/IRB review.
- In line with GitHub's Acceptable Use Policies on dual-use security content,
  this project ships with the documentation and context needed to use it
  lawfully. Reports of misuse should go to the maintainer and, where applicable,
  GitHub.

## 🔧 Lab Requirements

- Linux-based operating system
- Python 3.x
- WiFi adapter supporting monitor mode and packet injection
- Root privileges
- **An isolated test network you own** (see [SECURITY.md's lab
  section](SECURITY.md#controlled-lab-testing))

## 🔌 Supported Network Adapters

WiFiStrike works with most WiFi adapters that support monitor mode (many modern
laptops have built-in monitor-mode-capable adapters), including:
- Alfa AWUS036ACH
- TP-Link TL-WN722N (v1)
- Panda PAU09
- Many other Atheros, Ralink, and Realtek chipset-based adapters

## 📦 Installation

Installation requires root (it copies a script into `/usr/bin` and installs
packages), so **do not pipe a downloaded script straight into `bash`** —
always fetch the source, review it, and verify it's what you expect before
running anything as root.

### Verifiable Installation

```bash
# 1. Clone the repository (or download+extract a tagged release instead)
git clone https://github.com/arxhr007/wifistrike
cd wifistrike

# 2. Verify you're on a commit/tag you trust, e.g. check the commit hash
#    matches what's shown on GitHub for this repo/tag:
git log -1 --format="%H %ci"

# 3. Read install.sh before running it — it will run as root
cat install.sh

# 4. Install required Python packages
sudo pip install -r requirements.txt

# 5. Run the installation script
sudo bash install.sh
```

If you prefer not to clone with `git`, download a specific release
archive from the [Releases page](https://github.com/arxhr007/wifistrike/releases)
or the [repository's commit history](https://github.com/arxhr007/wifistrike/commits/main)
over HTTPS from `github.com` directly (not a third-party paste site), so the
content you're running is attributable to a specific, auditable commit
rather than an unversioned, unreviewable paste.

### Uninstall is Reversible

See [Uninstallation](#%EF%B8%8F-uninstallation) below — `uninstall.sh` removes
`/usr/bin/wifistrike` if you want to remove the tool.

## 🧪 Experiment Workflow

> Run every on-air step only against an isolated test network you own. The
> commands below describe a lab measurement, not an attack on a live network.

### Baseline run
```bash
sudo wifistrike
```
Auto-detects a monitor-mode interface and walks you through interface →
AP discovery → client discovery → deauthentication, for a controlled
end-to-end observation.

### Specifying the lab interface
```bash
sudo wifistrike -i [interface_name]
# Example:
sudo wifistrike -i wlan0
```

### Scoping a measurement to specific devices
```bash
# Set gateway (access point) MAC address manually
sudo wifistrike -g [gateway_mac]

# Set target client MAC address manually
sudo wifistrike -t [target_mac]

# Broadcast deauthentication (affects ALL clients on the BSSID — lab only)
sudo wifistrike -t 0
```

### Combined parameters
```bash
sudo wifistrike -i [interface] -g [gateway_mac] -t [target_mac]
# Example (placeholder, locally-administered MACs):
sudo wifistrike -i wlan0 -g 02:00:00:00:00:01 -t 02:00:00:00:00:02
```

### Interface management
```bash
# Set interface to managed mode
sudo wifistrike --man [interface]

# Set interface to monitor mode
sudo wifistrike --mon [interface]
```

### Passive reconnaissance / observation
```bash
# List all network interfaces
sudo wifistrike -l

# Discover nearby access points
sudo wifistrike -sw

# Discover clients associated with an access point
sudo wifistrike -st

# Discover clients on a specific access point
sudo wifistrike -st -g [gateway_mac]
```

### Capturing the result
```bash
# Record exactly what is transmitted for frame-level analysis in Wireshark
sudo tcpdump -i wlan0 -y DLT_IEEE802_11_RADIO -w lab-capture.pcap
# filter in Wireshark: wlan.fc.type_subtype == 0x0c
```

## 📝 Command Reference

| Command | Description |
|---------|-------------|
| `-i`, `--interface` | Specify network interface |
| `-g`, `--gateway_mac` | Set access point MAC address |
| `-t`, `--target_mac` | Set target client MAC address |
| `-l`, `--list_interface` | List available network interfaces |
| `-sw`, `--scan_wifi` | Discover WiFi networks |
| `-st`, `--scan_target` | Discover associated clients |
| `--man` | Set interface to managed mode |
| `--mon` | Set interface to monitor mode |

## 🔬 Reproducibility & Offline Verification

A core goal of this project is that its claims about *what frames are sent* are
checkable without any radio. Frame construction and parsing are pure functions
covered by unit tests that build and parse **synthetic** Scapy packets entirely
in memory — no interface, root, or radio required:

```bash
pip install -r requirements.txt -r requirements-dev.txt
pytest
```

This is the recommended first step before any on-air lab work. See
[`tests/README.md`](tests/README.md) and
[SECURITY.md's lab-testing section](SECURITY.md#controlled-lab-testing) for how
to progress from offline verification to controlled, RF-isolated lab
measurement.

## 📚 Background & Further Reading

- IEEE Std 802.11-2020 — *Wireless LAN Medium Access Control (MAC) and Physical
  Layer (PHY) Specifications* (management frames; §9, §12).
- IEEE Std 802.11w-2009 — *Protected Management Frames (PMF)*.
- Wi-Fi Alliance, *WPA3 Specification* (mandates PMF).
- M. Vanhoef and F. Piessens, "Advanced Wi-Fi Attacks Using Commodity
  Hardware," ACSAC 2014 — context on management-frame and injection behaviour.
- J. Bellardo and S. Savage, "802.11 Denial-of-Service Attacks: Real
  Vulnerabilities and Practical Solutions," USENIX Security 2003 — the classic
  analysis of deauthentication DoS.

## 🗑️ Uninstallation

```bash
sudo bash uninstall.sh
```

## 📸 Screenshots

![WiFiStrike in action](https://raw.githubusercontent.com/arxhr007/wifistrike/main/img/Screenshot%20from%202024-08-02%2019-44-52.png)

## 🤝 Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md)
before opening an issue or pull request — it covers the offline-only testing
policy, the "no real-world targets in bug reports" rule, and the coding
conventions for this project.

All participation is governed by our
[Code of Conduct](CODE_OF_CONDUCT.md).

## 🔖 Citation

If this instrument supports academic or course work, please cite it. See
[`CITATION.cff`](CITATION.cff), or use GitHub's "Cite this repository" button.

## 👨‍💻 Author

- **Aaron** ([@arxhr007](https://github.com/arxhr007))

## 🔗 Check Out My Other Projects

<a href="https://github.com/arxhr007/Aliens_eye" target="_blank">
  <img align="center" src="https://github-readme-stats.vercel.app/api/pin/?username=arxhr007&repo=Aliens_eye&show_icons=true&theme=chartreuse-dark">
</a>
<a href="https://github.com/arxhr007/Malware-Sandbox-Evasion" target="_blank">
  <img align="center" src="https://github-readme-stats.vercel.app/api/pin/?username=arxhr007&repo=Malware-Sandbox-Evasion&show_icons=true&theme=chartreuse-dark">
</a>

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.
