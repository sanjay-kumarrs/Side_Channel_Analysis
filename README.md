# H_S_SIDE — Side-Channel Attack Vector Static Analysis & Detection Tool

<p align="center">
  <strong>🔵 H_S_SIDE v1.0.0</strong><br>
  <em>Comprehensive Static Analysis for Side-Channel Attack Vectors</em><br>
  <sub>by SwiftSafe</sub>
</p>

---

## Overview

**H_S_SIDE** is a CLI-based static analysis tool that detects and assesses side-channel attack vulnerabilities on a target system. It provides a modular, interactive menu-driven interface that covers **all essential side-channel attack categories** — from timing attacks to speculative execution, cache-based attacks, and power analysis.

> ⚠️ **Disclaimer**: This tool is for **AUTHORIZED** security testing and educational purposes **ONLY**. Unauthorized access to computer systems is **ILLEGAL**. Use responsibly.

---

## Architecture

```
H_S_SIDE/
│
├── sidechannel_tool/                # Main package
│   ├── __init__.py                  # Package metadata (version, author)
│   ├── __main__.py                  # Entry point for `python -m sidechannel_tool`
│   ├── main.py                      # CLI dispatcher + interactive menu loop
│   ├── cli_parser.py                # Argparse subcommand definitions
│   │
│   ├── modules/                     # Analysis modules (one per attack vector)
│   │   ├── __init__.py
│   │   ├── timing_analyzer.py       # [1] Timing side-channel analysis
│   │   ├── cache_analyzer.py        # [2] Cache-based attack detection
│   │   ├── power_analyzer.py        # [3] Power analysis / PLATYPUS / Hertzbleed
│   │   ├── speculative_analyzer.py  # [4] Spectre / Meltdown / MDS detection
│   │   ├── kernel_checker.py        # [5] Kernel & OS hardening verification
│   │   ├── crypto_auditor.py        # [6] Crypto library side-channel audit
│   │   ├── mitigation_advisor.py    # [7] Remediation recommendation engine
│   │   └── report_generator.py      # [8] JSON / Text / HTML report generation
│   │
│   └── utils/                       # Shared utilities
│       ├── __init__.py
│       ├── colors.py                # ANSI color output (cross-platform)
│       ├── banner.py                # ASCII art banner
│       ├── logger.py                # Logging configuration
│       └── validators.py            # Input validation helpers
│
├── setup.py                         # Package installation
├── requirements.txt                 # Dependencies
└── README.md                        # This file
```

### Architecture Diagram

```
┌──────────────────────────────────────────────────────────────┐
│                     H_S_SIDE CLI                             │
│                                                              │
│  ┌─────────────┐    ┌──────────────┐    ┌────────────────┐   │
│  │  CLI Parser  │───▶│  Dispatcher  │───▶│ Interactive    │   │
│  │  (argparse)  │    │  (main.py)   │    │ Menu Loop      │   │
│  └─────────────┘    └──────┬───────┘    └────────────────┘   │
│                            │                                  │
│            ┌───────────────┼───────────────┐                  │
│            ▼               ▼               ▼                  │
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────┐          │
│  │   Module 1   │ │   Module 2   │ │   Module N   │          │
│  │   Timing     │ │    Cache     │ │    ...       │          │
│  │   Analyzer   │ │   Analyzer   │ │              │          │
│  └──────┬───────┘ └──────┬───────┘ └──────┬───────┘          │
│         │                │                │                   │
│         ▼                ▼                ▼                   │
│  ┌─────────────────────────────────────────────┐             │
│  │          Mitigation Advisor                  │             │
│  │  (Aggregates results → recommendations)     │             │
│  └──────────────────┬──────────────────────────┘             │
│                     ▼                                         │
│  ┌─────────────────────────────────────────────┐             │
│  │          Report Generator                    │             │
│  │  (JSON / Text / HTML output)                │             │
│  └─────────────────────────────────────────────┘             │
│                                                              │
│  ┌─────────────────────────────────────────────┐             │
│  │              Utilities                       │             │
│  │  colors.py │ banner.py │ logger.py │ etc.   │             │
│  └─────────────────────────────────────────────┘             │
└──────────────────────────────────────────────────────────────┘
```

---

## Modules

### 1. ⏱️ Timing Side-Channel Analyzer (`timing`)
- Measures system timer resolution (time.time, perf_counter, monotonic, process_time)
- Checks RDTSC (Read Time-Stamp Counter) instruction accessibility
- Detects high-resolution timer availability (sub-microsecond)
- Performs timing variance analysis (constant-time behavior check)
- Checks OS-level timing mitigations
- References: CVE-2018-5407 (PortSmash), CVE-2017-5715 (Spectre V2)

### 2. 💾 Cache Side-Channel Analyzer (`cache`)
- Enumerates CPU cache hierarchy (L1/L2/L3 topology)
- Identifies shared caches (cross-core attack surface)
- Checks Meltdown/Spectre/L1TF/MDS mitigations via kernel sysfs
- Detects KSM (Kernel Same-page Merging) — Flush+Reload enabler
- Analyzes Transparent Huge Pages configuration
- Checks shared memory segments
- References: CVE-2017-5754 (Meltdown), CVE-2018-3615 (L1TF/Foreshadow), CVE-2020-0549 (CacheOut)

### 3. ⚡ Power Analysis Detector (`power`)
- Checks Intel RAPL interface accessibility (PLATYPUS attack surface)
- Enumerates RAPL power domains and read permissions
- Analyzes DVFS (Dynamic Voltage/Frequency Scaling) configuration
- Detects Turbo Boost — Hertzbleed attack enabler
- Scans power monitoring interfaces (hwmon, nvidia-smi, battery)
- References: CVE-2020-8694/8695 (PLATYPUS), CVE-2021-0086 (Hertzbleed)

### 4. 🧠 Speculative Execution Analyzer (`speculative`)
- Identifies CPU vendor, model, and microarchitecture
- Checks hardware mitigation CPU flags (IBRS, IBPB, STIBP, SSBD, MD_CLEAR, etc.)
- Reads kernel vulnerability status files for all known speculative attacks
- Detects SMT/HyperThreading status (cross-thread attack enabler)
- Covers 11+ CVEs: Spectre V1/V2, Meltdown, Spectre V4, L1TF, MDS/ZombieLoad, TSX Async Abort, SRBDS, Downfall/GDS, Inception

### 5. 🛡️ Kernel & OS Hardening Checker (`kernel`)
- Verifies ASLR level (0=off, 1=partial, 2=full)
- Checks KASLR (Kernel ASLR) status
- Audits kernel parameters: kptr_restrict, dmesg_restrict, perf_event_paranoid, ptrace_scope, unprivileged_bpf
- Checks kernel lockdown mode
- Verifies VBS, Credential Guard, Secure Boot (Windows)
- Verifies SIP (macOS)
- Detects sensitive running processes (ssh, keyring, database, VPN)

### 6. 🔐 Crypto Library Auditor (`crypto`)
- Detects OpenSSL version and installation
- Cross-references against known CVEs (Heartbleed, RSA Timing Oracle, etc.)
- Scans for weak cipher suites (RC4, DES, MD5, NULL, EXPORT)
- Detects other crypto libraries (libsodium, GnuTLS, NSS, Windows CNG)
- Checks Python constant-time primitives (hmac.compare_digest, secrets module)
- Verifies installed Python crypto packages

### 7. 💡 Mitigation Advisor (`mitigate`)
- Aggregates findings from all modules
- Generates prioritized, platform-specific remediation recommendations
- Includes severity rating, description, commands, and performance impact
- 12+ mitigation entries covering SMT, RAPL, KPTI, ASLR, KSM, microcode, crypto, etc.

### 8. 📄 Report Generator (`report`)
- Generates JSON, plain text, or HTML reports
- Includes system fingerprint, risk scoring, module results, and recommendations
- HTML reports feature a dark-theme glassmorphism design
- Computes weighted overall risk score (0–5 scale)

### 9. 🚀 Full Scan (`full`)
- Runs all 8 modules sequentially
- Generates a comprehensive assessment report
- Supports `--skip-timing` for faster scans

---

## Installation

### Prerequisites
- Python 3.8+
- Virtual environment (recommended)

### Setup

```bash
# Create and activate virtual environment
python -m venv venv_side
# Windows
venv_side\Scripts\activate
# Linux/macOS
source venv_side/bin/activate

# Install dependencies
pip install -r requirements.txt

# Install the tool (optional, for CLI entry point)
pip install -e .
```

---

## Usage

### Interactive Menu Mode

```bash
# Run without arguments to launch the interactive menu
python -m sidechannel_tool
```

This opens a menu loop where you select modules by number (1–9). Each module prompts for configuration parameters and displays results. Press `0` to exit.

### CLI Subcommand Mode

```bash
# Run individual modules directly
python -m sidechannel_tool timing --iterations 200
python -m sidechannel_tool cache
python -m sidechannel_tool power
python -m sidechannel_tool speculative
python -m sidechannel_tool kernel
python -m sidechannel_tool crypto
python -m sidechannel_tool mitigate
python -m sidechannel_tool report --report-format html

# Full scan
python -m sidechannel_tool full --report-format html

# Save output
python -m sidechannel_tool full -o results.json

# Verbose mode
python -m sidechannel_tool timing -v

# Suppress banner
python -m sidechannel_tool cache --no-banner
```

### Available Commands

| Command      | Description                                    |
|:-------------|:-----------------------------------------------|
| `timing`     | Timing side-channel vulnerability analysis     |
| `cache`      | Cache-based attack detection                   |
| `power`      | Power analysis / PLATYPUS / Hertzbleed         |
| `speculative`| Spectre / Meltdown / MDS detection             |
| `kernel`     | Kernel & OS hardening verification             |
| `crypto`     | Crypto library side-channel audit              |
| `mitigate`   | Generate remediation recommendations           |
| `report`     | Generate JSON / Text / HTML report             |
| `full`       | Run ALL modules + generate comprehensive report|

### Global Options

| Option        | Description                          |
|:--------------|:-------------------------------------|
| `-V, --version` | Show tool version                 |
| `-v, --verbose`  | Enable debug output              |
| `-o, --output`   | Save results to file             |
| `--format`       | Output format (json/text/html)   |
| `--no-banner`    | Suppress the ASCII banner        |

---

## Side-Channel Attack Categories Covered

| Category                    | Attack Examples                           | Modules           |
|:----------------------------|:------------------------------------------|:-------------------|
| **Timing Attacks**          | PortSmash, Timing Oracles                | timing, crypto     |
| **Cache Attacks**           | Flush+Reload, Prime+Probe, Evict+Time   | cache              |
| **Speculative Execution**   | Spectre, Meltdown, MDS, L1TF, Downfall  | speculative, cache |
| **Power Analysis**          | PLATYPUS, Hertzbleed                     | power              |
| **Microarchitectural**      | ZombieLoad, CacheOut, SRBDS, Inception   | speculative        |
| **Crypto Implementation**   | RSA Timing, Non-constant-time compare    | crypto, timing     |
| **OS/Kernel Weaknesses**    | ASLR bypass, Kernel pointer leaks        | kernel             |

---

## CVE Database

The tool references **25+ CVEs** across all modules:

- **CVE-2017-5753** — Spectre V1 (Bounds Check Bypass)
- **CVE-2017-5715** — Spectre V2 (Branch Target Injection)
- **CVE-2017-5754** — Meltdown (Rogue Data Cache Load)
- **CVE-2018-3615** — L1TF / Foreshadow
- **CVE-2018-3639** — Spectre V4 (SSBD)
- **CVE-2018-5407** — PortSmash
- **CVE-2019-11091** — ZombieLoad / MDSUM
- **CVE-2019-11135** — TSX Async Abort
- **CVE-2020-0543** — SRBDS / CrossTalk
- **CVE-2020-0549** — CacheOut / L1DES
- **CVE-2020-8694** — PLATYPUS
- **CVE-2022-4304** — OpenSSL RSA Timing Oracle
- **CVE-2022-40982** — Downfall / GDS
- **CVE-2023-20569** — Inception (AMD)
- *...and more*

---

## Cross-Platform Support

| Platform  | Support Level | Notes                                        |
|:----------|:-------------|:---------------------------------------------|
| Linux     | Full          | sysfs, /proc, sysctl, powercap, hwmon        |
| Windows   | Full          | WMI, Registry, PowerShell, psutil            |
| macOS     | Partial       | sysctl, csrutil, built-in mitigations        |

---

## Output Formats

### JSON Report
Machine-readable format with full scan data, suitable for automation and integration.

### Text Report
Human-readable plaintext summary with risk levels and recommendations.

### HTML Report
Visually rich dark-themed report with glassmorphism design, risk badges, and color-coded severity indicators. Ideal for sharing with stakeholders.

---

## License

For authorized security testing and educational purposes only.

---

<p align="center">
  <strong>H_S_SIDE v1.0.0</strong> | SwiftSafe | Side-Channel Analysis Tool
</p>
