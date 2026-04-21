![DSA-EDR Banner](assets/banner.png)

# 🛡️ DSA-EDR: Advanced Behavioral Endpoint Detection & Response

**DSA-EDR** is a native Windows security monitoring system built for my 3rd Semester Data Structures and Algorithms (DSA) course. It demonstrates how core computer science concepts are used to defend modern computers against cyber attacks.

## 💡 In Simple Words...
Imagine a "Security Guard" that watches everything happening on your computer. 
- It lists every program (process) that is currently running.
- It checks if any program is behaving like a virus or a hacker tool.
- If it finds something "fishy," it alerts you and shows exactly how that program started.
- You can use the dashboard to **TERMINATE (Kill)** any dangerous program immediately to keep your system safe.

---

## 🚀 Detailed Overview
The system combines a high-performance **C++ monitoring engine** with a modern **Python-based dashboard**. It doesn't just look at names; it analyzes the "lineage" and "internal behavior" of every process to catch complex threats that standard antivirus might miss.

### 🧠 Data Structures in Action (The "DSA" Part)
- **Graph (Adjacency List):** Stores the "Family Tree" of every process. If `Chrome` starts `Cmd`, which starts `Malware`, the graph records those links.
- **BFS (Breadth-First Search):** Powers the **Taint Propagation** algorithm. If a parent process is found to be malicious, BFS automatically "spreads" the infection status to all its children.
- **Bloom Filter:** A probabilistic data structure that allows the system to check if a program matches thousands of known malware signatures in near-instant ($O(1)$) time.
- **Priority Queue (Heap):** Categorizes and ranks active processes by their "Risk Score," ensuring the user sees the most dangerous threats at the top of the monitor list.
- **Hash Map (Unordered Map):** Stores the deterministic signature database for millisecond-fast lookups.

---

## 🛡️ The Cybersecurity Depth
This project implements several advanced defensive techniques used in professional EDR products:

### 1. Behavioral Trace (Taint Chains)
Standard task managers only show you *what* is running. This EDR shows you **how it got there**. If a malicious script spawns a hidden shell, you will see the full **Infection Chain** (e.g., `outlook.exe -> powershell.exe -> malicious_payload.exe`).

### 2. DLL Sideloading Detection
Hackers often use "DLL Sideloading" to trick safe programs into running malicious code. This system monitors every DLL (Module) loaded by a process and flags suspicious activity, such as a basic command shell suddenly loading networking libraries (`ws2_32.dll`) or modules from a "Temp" directory.

### 3. Masquerading Detection
Detects processes trying to look like system files. For example, if `svchost.exe` is running but its parent isn't `services.exe`, the EDR flags it as a "Masquerading Attack."

### 4. PID Reuse Protection
To prevent "Ghost History" (where a new program accidentally inherits the bad reputation of a dead program with the same ID), this system verifies the **Process Creation Timestamp**.

---

## ✨ Core Functionality
- **Live Process Monitoring:** Real-time visibility into every active PID, its path, and its digital signature status.
- **Automated Risk Scoring:** Heuristic engine calculates a risk percentage (0-100%) for every program.
- **Instant Response:** One-click "Terminate" functionality to kill malicious processes.
- **Forensic Reporting:** Generates a professional HTML "Incident Report" with actionable advice and threat summaries.
- **Security Alerts:** Persistent logging of every threat detected for later review.

## 🛠️ Installation & Setup

### Prerequisites
- Windows OS (64-bit)
- Visual Studio with C++ Build Tools
- Python 3.10+

### 1. Compile the Backend
Open a **Developer Command Prompt for VS** and run:
```powershell
cd "CPP backend"
cl /EHsc process_monitor.cpp
```

### 2. Setup the GUI
```powershell
pip install customtkinter matplotlib
```

## 🎮 Running the Simulation
1. **Start the Backend:** Run `process_monitor.exe`.
2. **Start the GUI:** Run `python main.py`.
3. **Trigger Attacks:** Run `test_suite.bat` to simulate safe "attacks" and watch the EDR detect them in real-time.

---
*Developed by Huzaifah Naeem (Huzam) | 3rd Semester Cybersecurity DSA Project*
