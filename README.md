<div align="center">

# 🎯 DahuaSpray

**Smart Dahua DVR/NVR/IP Camera Credential Tester**  
Lockout-aware · Multi-host rotation · Stops on success · Ctrl+C resumable

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=flat-square&logo=python)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Kali-red?style=flat-square&logo=linux)](https://www.kali.org/)
[![Status](https://img.shields.io/badge/Status-Active-brightgreen?style=flat-square)]()

> **For authorized security testing and penetration testing only.**  
> Never use against systems you do not own or have explicit written permission to test.

</div>

---

## 📖 Overview

DahuaSpray is a Python tool for testing credentials on Dahua DVR/NVR/IP camera devices via the official documented **HTTP RPC2 API** — the same interface used by the Dahua web UI, SmartPSS, and mobile apps.

It intelligently handles Dahua's account lockout system by rotating between hosts or usernames instead of hammering a single target. The moment valid credentials are found it **stops immediately**, saves the result to `success.txt`, and exits cleanly. Press Ctrl+C at any time to save your exact position and resume later with a single flag.

---

## ✨ Features

| Feature | Description |
|---|---|
| 🛑 **Stops on first success** | Exits immediately the moment valid credentials are found |
| 💾 **Auto-saves `success.txt`** | Every hit is appended to `success.txt` in real time |
| 🔄 **Smart lockout routing** | Rotates to next host or username on lockout — never wastes attempts |
| 🎯 **Two spray modes** | Single-username host rotation · Multi-username per-host switching |
| ⏸️ **Ctrl+C saves session** | Auto-saves `dahua_session.json` so you can resume exactly where you stopped |
| 📂 **File-based resume** | `--continue dahua_session.json` picks up from the last run |
| 📋 **File-based input** | Hosts, users, and passwords each loaded from plain text files |
| 🌈 **Coloured output** | ANSI colour in TTY, clean plain text when piped or redirected |
| 0️⃣ **Zero dependencies** | Pure Python stdlib — no `pip install` needed |

---

## ⚙️ How It Works

### Mode 1 — Single Username (`--user admin`)

Used when you pass a single username directly or a file containing only one line.

```
Host 1 → try pass1 ✗, pass2 ✗, pass3 → LOCKED
           ↓ move to Host 2, continue from pass3 (cursor preserved)
Host 2 → pass3 ✗, pass4 ✗, pass5 → LOCKED
           ↓ move to Host 3, continue from pass5
           ...
Host N → wrap back to Host 1
           ↓ continue until all passwords tried on all hosts
           ↓ STOP IMMEDIATELY if any attempt succeeds ✓
```

Passwords are **never restarted from the top** after a lockout — the cursor carries over to the next host so no attempt is wasted.

---

### Mode 2 — Userlist (`--user users.txt` with 2+ lines)

Used when you pass a file containing multiple usernames.

```
Host 1:
  user1 → pass1 ✗, pass2 ✗, pass3 → LOCKED
            ↓ switch to user2, continue from pass3
  user2 → pass3 ✗, pass4 → LOCKED
            ↓ switch to user3 ...
  All users locked → move to Host 2 (fresh lockout state)

Host 2:
  user1 → start again (lockout state cleared per-host)
  ...
  ↓ STOP IMMEDIATELY if any attempt succeeds ✓
```

---

### On Success

The instant valid credentials are found:

1. A success banner is printed
2. The credential is appended to `success.txt`
3. The tool exits — no more attempts made

```
╔══════════════════════════════════════════════════════╗
║                  ✓  FOUND  ✓                         ║
╠══════════════════════════════════════════════════════╣
║  Host     : 192.168.87.26
║  Username : admin
║  Password : admin123
║  Saved to : success.txt
╚══════════════════════════════════════════════════════╝
```

`success.txt` format (one line per hit, appended across all runs):
```
[2026-08-28T14:33:12]  192.168.87.26  admin:admin123
[2026-08-28T14:51:04]  192.168.87.31  operator:12345
```

---

### Ctrl+C — Save & Resume

Press Ctrl+C at any time to safely interrupt. The tool will:

1. Print your exact current position (host / user / password line numbers)
2. Auto-save `dahua_session.json` (or your custom `--session` file)
3. Show the exact command to resume

```
╔══════════════════════════════════════════════════════╗
║              CURRENT POSITION                        ║
╠══════════════════════════════════════════════════════╣
║  Host     (line 3   ) : 192.168.87.102
║  Username (line 1   ) : admin
║  Password (line 47  ) : Summer2024
╠══════════════════════════════════════════════════════╣
║  Session saved → dahua_session.json
║  Resume with:  --continue dahua_session.json
╚══════════════════════════════════════════════════════╝
```

The session file looks like this:
```json
{
  "saved_at": "2026-08-28T14:32:01",
  "host_line": 3,
  "user_line": 1,
  "pass_line": 47,
  "host": "192.168.87.102",
  "user": "admin",
  "password": "Summer2024",
  "mode": "single"
}
```

> The session file is **always replaced** (never appended) so it always reflects the latest position.

---

## 🚀 Installation

```bash
# Clone the repo
git clone https://github.com/IMApurbo/dahuaspray.git
cd dahuaspray

# No dependencies — pure Python 3.10+
python3 dahua_spray.py --help
```

---

## 📁 Input File Format

One entry per line. Blank lines and lines starting with `#` are ignored.

**`hosts.txt`**
```
# DVRs on the test network
192.168.1.100
192.168.1.101
192.168.1.108
```

**`users.txt`**
```
admin
operator
user
```

**`passwords.txt`**
```
admin
Admin@123
12345
password
```

---

## 🛠️ Usage

### Single username — host rotation mode

```bash
python3 dahua_spray.py \
    --host hosts.txt \
    --user admin \
    --password passwords.txt
```

### Userlist — per-host username switching mode

```bash
python3 dahua_spray.py \
    --host hosts.txt \
    --user users.txt \
    --password passwords.txt
```

### Save results to JSON as well

```bash
python3 dahua_spray.py \
    --host hosts.txt \
    --user admin \
    --password passwords.txt \
    --output found.json
```

### Custom session file name

```bash
python3 dahua_spray.py \
    --host hosts.txt \
    --user admin \
    --password passwords.txt \
    --session myrun_session.json
```

### Resume from session file (after Ctrl+C)

```bash
python3 dahua_spray.py \
    --host hosts.txt \
    --user admin \
    --password passwords.txt \
    --continue dahua_session.json
```

### Resume from manual line numbers (alternative)

```bash
# Line numbers are printed on Ctrl+C if session save fails
python3 dahua_spray.py \
    --host hosts.txt \
    --user admin \
    --password passwords.txt \
    --continue 3 1 47
```

### Adjust timing

```bash
python3 dahua_spray.py \
    --host hosts.txt \
    --user admin \
    --password passwords.txt \
    --delay 2.0 \
    --timeout 8.0
```

---

## 🏴 All Flags

| Flag | Type | Default | Description |
|---|---|---|---|
| `--host` | file | *required* | File with one host/IP per line |
| `--user` | file or string | *required* | Single username **or** path to a usernames file |
| `--password` | file | *required* | File with one password per line |
| `--delay` | float | `1.0` | Seconds between each attempt |
| `--timeout` | float | `5.0` | HTTP request timeout in seconds |
| `--session` | file | `dahua_session.json` | Where to save/load the session state |
| `--output` | file | none | Also save found credentials to a JSON file at the end |
| `--continue` | file or 3 ints | none | Resume: pass session file **or** `HOST_LINE USER_LINE PASS_LINE` |

---

## 📊 Sample Output

```
╔══════════════════════════════════════════════════════╗
║   Dahua Credential Tester   [SINGLE-USER]
╠══════════════════════════════════════════════════════╣
  Hosts      : 3
  Users      : 1  (direct: admin)
  Passwords  : 150
  Delay      : 1.0s   Timeout: 5.0s
  Session    : dahua_session.json  (auto-saved on Ctrl+C)
  Successes  : success.txt  (appended immediately on hit)
  Stops      : immediately on first success
╚══════════════════════════════════════════════════════╝

── Host [1/3] 192.168.1.100 ─────────────────────
[*]   H[1/3] 192.168.1.100   U[1/1] admin   P[1/150] admin
[-]   ✗ fail
[*]   H[1/3] 192.168.1.100   U[1/1] admin   P[2/150] admin123
[-]   ✗ fail
[!]   LOCKED (300s) — next host, continuing from pass line 3

── Host [2/3] 192.168.1.101 ─────────────────────
[*]   H[2/3] 192.168.1.101   U[1/1] admin   P[3/150] Admin@2024
╔══════════════════════════════════════════════════════╗
║                  ✓  FOUND  ✓                         ║
╠══════════════════════════════════════════════════════╣
║  Host     : 192.168.1.101
║  Username : admin
║  Password : Admin@2024
║  Saved to : success.txt
╚══════════════════════════════════════════════════════╝
```

---

## 📂 Output Files

| File | When created | Contents |
|---|---|---|
| `success.txt` | On every successful login | One timestamped line per credential found, appended forever |
| `dahua_session.json` | On Ctrl+C | Current position — always replaced with latest state |
| `found.json` | End of run (if `--output` set) | JSON array of all found credentials |

---

## 🔐 How Dahua Lockout Works

Dahua devices track failed login attempts per username and lock the account for a configurable period (default ~5 minutes) after a set number of failures (default 3).

The API response tells you exactly how many attempts remain:

```json
{
  "result": false,
  "params": {
    "remainLoginTimes": 1,
    "remainLockSecond": 0
  },
  "error": {
    "code": 268632085,
    "message": "User or password not valid!"
  }
}
```

| `remainLoginTimes` | `remainLockSecond` | Meaning |
|---|---|---|
| `> 0` | `0` | Wrong password, still attempts left |
| `0` | `> 0` | Account just locked — N seconds to wait |
| `0` | `> 0` | Account already locked from a prior run |

DahuaSpray detects all three states and reacts accordingly — rotating hosts or users instead of waiting.

---

## ⚠️ Legal Disclaimer

This tool is provided for **educational and authorized penetration testing purposes only**.

- ✅ You own the target device
- ✅ You have **explicit written permission** from the device owner
- ✅ You are operating within a controlled lab / test environment

Using this tool against systems without authorization is **illegal** and may violate the Computer Fraud and Abuse Act (CFAA), the Computer Misuse Act (UK), or equivalent laws in your jurisdiction. The author assumes **no liability** for any misuse or damage caused by this tool.

---

## 🤝 Contributing

Pull requests are welcome. For major changes, open an issue first to discuss what you'd like to change.

1. Fork the repo
2. Create your branch (`git checkout -b feature/your-feature`)
3. Commit your changes (`git commit -m 'Add your feature'`)
4. Push to the branch (`git push origin feature/your-feature`)
5. Open a Pull Request

---

## 📄 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

---

<div align="center">
Made by <a href="https://github.com/IMApurbo">IMApurbo</a>
</div>
