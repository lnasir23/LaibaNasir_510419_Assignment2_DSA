# Network Monitor – CS250 Assignment 2
**Fall 2025 | BSDS-2**
*Custom Stack & Queue Implementation with Raw Socket Packet Capture*

---

## Overview
This project implements a **continuous network packet capture, filtering, dissection, and replay system** in C++ on Linux using **raw sockets** and **custom data structures** (no `std::stack` or `std::queue` allowed).

### Key Features
- **Custom Stack**: For protocol layer parsing (Ethernet → IPv4/IPv6 → TCP/UDP)
- **Custom Queue**: For packet buffering and management
- **Real-time Capture**: Using `AF_PACKET` raw sockets
- **IP Filtering**: Filter by source/destination IPs
- **Replay with Delay**: `Delay = Packet Size / 1000 ms`
- **Error Handling**: Up to **2 retries**, failed packets go to backup
- **Full Dissection**: Ethernet, IPv4, IPv6, TCP, UDP
- **Thread-safe**: Mutex-protected display and queue access

---

## System Requirements
| Requirement | Details |
|-----------|--------|
| OS | **Ubuntu 22.04 LTS or 24.04 LTS** (in Oracle VM VirtualBox) |
| Privileges | **Root access (sudo)** |
| Compiler | `g++` (GNU C++ Compiler) |
| Network | Active interface (e.g., `eth0`, `enp0s3`) with traffic |
| VirtualBox Settings | **Enable Promiscuous Mode** in network adapter |

---

## Setup on Oracle VM VirtualBox (Ubuntu)

### 1. **Install Ubuntu in VirtualBox**
- Download [Ubuntu ISO](https://ubuntu.com/download/desktop)
- Create VM with:
  - 4+ GB RAM
  - 15+ GB disk
  - **Network Adapter**: **Bridged Adapter** or **NAT with port forwarding**

> **Important**: Use **Bridged Adapter** to capture real network traffic.

---

### 2. **Enable Promiscuous Mode (Critical for Packet Capture)**
1. Shut down the VM.
2. In VirtualBox → Settings → Network → Adapter 1
   - **Attached to**: `Bridged Adapter`
   - **Name**: Select your host’s active network (Wi-Fi/Ethernet)
   - **Advanced** → **Promiscuous Mode**: `Allow All`
   - Check **Cable Connected**

> Without this, raw socket capture will see **no packets**.

---

### 3. **Update System & Install Build Tools**
Open **Terminal** and run:
```bash
sudo apt update
sudo apt upgrade -y
sudo apt install build-essential -y