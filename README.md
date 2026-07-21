# 🛡️ Packet Sniffer

A Python-based network packet sniffer built with **Scapy** that captures live network traffic, identifies common protocols, logs packet information, and provides a protocol summary. This project was created to strengthen networking fundamentals and hands-on Cyber Security skills.

---

## 📌 Features

- Capture live network packets
- Detect IP packets
- Identify TCP, UDP, and ICMP protocols
- Display packet details in real time
- Count captured protocols automatically
- Save packet information to a log file
- Gracefully stop capturing using `Ctrl + C`
- Show protocol summary before exiting

---

## 🛠️ Tech Stack

- Python 3
- Scapy
- Npcap (Windows)
- Collections (Counter)
- Datetime

---

## 📂 Project Structure

```text
packet-sniffer/
│
├── packet_sniffer.py
├── packet_log.txt
└── README.md
```

---

## ⚙️ Installation

### Clone the repository

```bash
git clone https://github.com/<your-username>/packet-sniffer.git
```

### Go to the project folder

```bash
cd packet-sniffer
```

### Install dependencies

```bash
pip install scapy
```

### Install Npcap (Windows)

Download and install **Npcap**.

During installation, enable:

✅ Install Npcap in WinPcap API-compatible Mode

---

## ▶️ Run

```bash
python packet_sniffer.py
```

> **Note:** Run the terminal as Administrator on Windows if packet capturing doesn't work.

---

## 📸 Sample Output

```text
======================================================================
Packet Number      : 1
Time               : 2026-07-21 19:30:11
----------------------------------------------------------------------
Source IP          : 192.168.1.5
Destination IP     : 142.250.183.14
TTL                : 128
Protocol           : TCP
Source Port        : 52144
Destination Port   : 443
Flags              : PA
======================================================================
```

---

## 📝 Packet Log

Every captured packet is stored in:

```text
packet_log.txt
```

Example:

```text
2026-07-21 19:30:11 | 192.168.1.5 -> 142.250.183.14 | TCP
2026-07-21 19:30:12 | 192.168.1.5 -> 8.8.8.8 | ICMP
2026-07-21 19:30:13 | 192.168.1.5 -> 1.1.1.1 | UDP
```

---

## 📊 Protocol Summary

When the program exits (`Ctrl + C`), a protocol summary is displayed.

Example:

```text
Protocol Summary
