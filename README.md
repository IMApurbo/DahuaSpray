<div align="center">

# 🎯 DahuaSpray

**Smart Dahua DVR/NVR/IP Camera Credential Tester**  
Lockout-aware · Multi-host rotation · Ctrl+C resumable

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

It intelligently handles Dahua's account lockout system by rotating between hosts or usernames instead of hammering a single target, and lets you resume exactly where you left off after any interruption.

---

## ✨ Features

| Feature | Description |
|---|---|
| 🔄 **Smart lockout routing** | On lockout, rotates to the next host or username automatically |
| 🎯 **Two spray modes** | Single-username host rotation · Multi-username per-host switching |
| ⏸️ **Ctrl+C resume** | Instantly shows your exact position and the command to continue |
| 📋 **File-based input** | Hosts, users, and passwords each read from plain text files |
| 💾 **JSON output** | Optionally saves all found credentials to a JSON file |
| 🌈 **Coloured output** | ANSI colour in TTY, clean plain text when piped |
| 0️⃣ **Zero dependencies** | Pure Python stdlib — no `pip install` needed |

---

## ⚙️ How It Works

### Mode 1 — Single Username (`--user admin`)

Used when you pass a single username directly or a file with only one line.

```
Host 1 → try pass1, pass2, pass3 … LOCKED
          ↓ move to Host 2, continue from pass3
Host 2 → pass3, pass4 … LOCKED
          ↓ move to Host 3, continue from pass4
          ...
Host N → wrap back to Host 1
          ↓ continue until all passwords tried on all hosts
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
           ↓ switch to user3 …
  All users locked → move to Host 2 (fresh lockout state)

Host 2:
  user1 → start again (lockout state cleared per-host)
  ...
```

---

## 🚀 Installation

```bash
# Clone the repo
git clone https://github.com/IMApurbo/dahuaspray.git
cd dahuaspray

# No dependencies needed — pure Python 3.10+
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

### Basic — single username

```bash
python3 dahua_spray.py \
    --host hosts.txt \
    --user admin \
    --password passwords.txt
```

### Basic — userlist

```bash
python3 dahua_spray.py \
    --host hosts.txt \
    --user users.txt \
    --password passwords.txt
```

### Save results to JSON

```bash
python3 dahua_spray.py \
    --host hosts.txt \
    --user admin \
    --password passwords.txt \
    --output found.json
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

### Resume after Ctrl+C

```bash
# When you press Ctrl+C, you'll see:
# ╔══════════════════════════════════════════════════════╗
# ║  Host     (line 3  ) : 192.168.1.102
# ║  Username (line 1  ) : admin
# ║  Password (line 47 ) : Summer2024
# ║    --continue 3 1 47
# ╚══════════════════════════════════════════════════════╝

python3 dahua_spray.py \
    --host hosts.txt \
    --user admin \
    --password passwords.txt \
    --continue 3 1 47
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
| `--output` | file | none | Save found credentials to JSON |
| `--continue` | 3 ints | none | Resume from `HOST_LINE USER_LINE PASS_LINE` |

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
╚══════════════════════════════════════════════════════╝

── Host [1/3] 192.168.1.100 ─────────────────────
[*]   H[1/3] 192.168.1.100   U[1/1] admin   P[1/150] admin
[-]   ✗ fail
[*]   H[1/3] 192.168.1.100   U[1/1] admin   P[2/150] admin123
[-]   ✗ fail
[!]   LOCKED (300s) — next host, continuing from pass line 3

── Host [2/3] 192.168.1.101 ─────────────────────
[*]   H[2/3] 192.168.1.101   U[1/1] admin   P[3/150] Admin@2024
[+]   ✓ SUCCESS  192.168.1.101  admin:Admin@2024
```

---

## 🔐 How Dahua Lockout Works

Dahua devices track failed login attempts per username and will lock the account for a configurable period (default ~5 minutes) after a set number of failures (default 3).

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
| `0` | `> 0` | Account just locked, N seconds to wait |
| `0` | `> 0` | Account already locked from a previous run |

DahuaSpray detects all three states and reacts accordingly.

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
