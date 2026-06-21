# SSH Brute‑Force Simulation Monitor

[![Python 3.6+](https://img.shields.io/badge/python-3.6+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![No Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)](https://github.com)

**A production‑ready, zero‑dependency SSH brute‑force detection simulator**  
Built entirely with Python standard libraries — ideal for security training, threat modelling, and CI/CD demonstrations.

---

## Overview

`ssh-brute-monitor` simulates a real‑time authentication log stream, analysing failed login attempts per source IP. It implements a sliding‑window rate‑limiting algorithm to detect and block IPs that exceed a configurable failure threshold within a defined time window. All logic is self‑contained, runs in a terminal, and requires no external packages or network hooks — making it safe for online sandboxes and restricted cloud environments.

---

## Features

- ✅ **Pure Python 3** – no third‑party dependencies
- ✅ **Real‑time console monitoring** with colour‑coded, blinking alerts
- ✅ **Sliding‑window rate limiter** – detects >5 failures in 10 seconds
- ✅ **Automatic IP banning** with visual notification
- ✅ **Per‑username authentication timeline** (baseline dictionary layout)
- ✅ **Final ASCII summary table** – IP activity, failure counts, and ban status
- ✅ **Configurable thresholds** – adjust failure window, attempt count, and success probability

---

## Intrusion Detection Mechanics

### Threshold Logic

The monitor maintains a **deque** of failure timestamps for each source IP. On every failed attempt, the current timestamp is appended, and all timestamps older than the `FAILURE_WINDOW` (default 10 s) are discarded. If the deque length exceeds `FAILURE_THRESHOLD` (default 5), an alert is triggered and the IP is **banned** permanently for the remainder of the simulation.

```python
# Pseudo‑code of the core detection
if len(timeline) > FAILURE_THRESHOLD:
    banned_ips.add(ip)
    trigger_alert()
