#define _CRT_SECURE_NO_WARNINGS

#include <algorithm>
#include <bitset>
#include <ctime>
#include <fstream>
#include <iostream>
#include <map>
#include <queue>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

// Network & System Headers 
#define _WINSOCKAPI_
#include <windows.h>
#include <iphlpapi.h>
#include <tlhelp32.h>
#include <winsock2.h>
#include <ws2tcpip.h>


#define PSAPI_VERSION 1
#include <psapi.h>

#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")

using namespace std;

// Bloom Filter
// purpose: O(1) probabilistic check for known flagged processes
class BloomFilter {
private:
  bitset<10000> bitArray;
  int size;

  // Hash function 1: Simple DJB2
  size_t hash1(const string &str) {
    unsigned long hash = 5381;
    for (char c : str) {
      hash = ((hash << 5) + hash) + c; /* hash * 33 + c */
    }
    return hash % size;
  }

  // Hash function 2: SDBM
  size_t hash2(const string &str) {
    unsigned long hash = 0;
    for (char c : str) {
      hash = c + (hash << 6) + (hash << 16) - hash;
    }
    return hash % size;
  }

public:
  BloomFilter() : size(10000) { bitArray.reset(); }

  void add(const string &str) {
    bitArray[hash1(str)] = 1;
    bitArray[hash2(str)] = 1;
  }

  bool possiblyContains(const string &str) {
    return bitArray[hash1(str)] && bitArray[hash2(str)];
  }

  // For demo purposes, showing utilization
  double getUtilization() { return (double)bitArray.count() / size * 100.0; }
};

// Process information structure
struct ProcessInfo {
  DWORD pid;
  DWORD parentPid;
  string name;
  string fullPath;
  time_t firstSeen;
  time_t lastSeen;
  int childCount;
  bool isSigned;

  // Security Flags
  bool flagged;
  bool isTainted;       // Propagated risk from parent
  DWORD taintSourcePid; // The original malicious process
  string taintChain;    // [NEW] Full path of infection

  string flagReason;
  int riskScore;

  FILETIME creationTime;        // [NEW] To uniquely identify a PID instance
  vector<string> loadedModules; // [NEW] List of loaded DLLs

  // For Priority Queue sorting (higher risk = higher priority)
  bool operator<(const ProcessInfo &other) const {
    return riskScore < other.riskScore;
  }
};

// Graph
class ProcessGraph {
private:
  map<DWORD, ProcessInfo> nodes;
  map<DWORD, vector<DWORD>> edges; // Adjacency List: Parent -> Children
  set<DWORD> knownProcesses;

public:
  void addProcess(const ProcessInfo &proc) {
    nodes[proc.pid] = proc;
    knownProcesses.insert(proc.pid);

    if (proc.parentPid != 0) {
      edges[proc.parentPid].push_back(proc.pid);

      if (nodes.find(proc.parentPid) != nodes.end()) {
        nodes[proc.parentPid].childCount++;
      }
    }
  }

  bool processExists(DWORD pid) {
    return knownProcesses.find(pid) != knownProcesses.end();
  }

  ProcessInfo *getProcess(DWORD pid) {
    if (nodes.find(pid) != nodes.end()) {
      return &nodes[pid];
    }
    return nullptr;
  }

  void removeProcess(DWORD pid) {
    knownProcesses.erase(pid);
    nodes.erase(pid);
    // Note: We don't remove edges efficiently here for simplicity (lazy
    // removal)
  }

  vector<DWORD> getChildren(DWORD pid) {
    if (edges.find(pid) != edges.end()) {
      return edges[pid];
    }
    return vector<DWORD>();
  }

  string escapeJSON(const string &s) {
    string result;
    for (char c : s) {
      if (c == '\\')
        result += "\\\\";
      else if (c == '\"')
        result += "\\\"";
      else if (c == '\n')
        result += "\\n";
      else if (c == '\r')
        result += "\\r";
      else if (c == '\t')
        result += "\\t";
      else
        result += c;
    }
    return result;
  }

  void exportToJSON(const string &filename) {
    string tempFilename = filename + ".tmp";
    ofstream file(tempFilename.c_str());
    if (!file.is_open()) {
      // Silently fail if busy
      return;
    }

    file << "{\n  \"processes\": [\n";

    bool first = true;
    for (auto it = nodes.begin(); it != nodes.end(); ++it) {
      if (!first)
        file << ",\n";
      first = false;

      ProcessInfo &proc = it->second;
      file << "    {\n";
      file << "      \"pid\": " << proc.pid << ",\n";
      file << "      \"parent_pid\": " << proc.parentPid << ",\n";
      file << "      \"name\": \"" << escapeJSON(proc.name) << "\",\n";
      file << "      \"path\": \"" << escapeJSON(proc.fullPath) << "\",\n";
      file << "      \"child_count\": " << proc.childCount << ",\n";
      file << "      \"is_signed\": " << (proc.isSigned ? "true" : "false")
           << ",\n";
      file << "      \"flagged\": " << (proc.flagged ? "true" : "false")
           << ",\n";
      file << "      \"is_tainted\": " << (proc.isTainted ? "true" : "false")
           << ",\n";
      file << "      \"taint_source\": " << proc.taintSourcePid << ",\n";
      file << "      \"taint_chain\": \"" << escapeJSON(proc.taintChain) << "\",\n";
      file << "      \"loaded_modules\": [";
      for (size_t i = 0; i < proc.loadedModules.size(); ++i) {
        file << "\"" << escapeJSON(proc.loadedModules[i]) << "\""
             << (i == proc.loadedModules.size() - 1 ? "" : ", ");
      }
      file << "],\n";
      file << "      \"flag_reason\": \"" << escapeJSON(proc.flagReason)
           << "\",\n";
      file << "      \"risk_score\": " << proc.riskScore << "\n";
      file << "    }";
    }

    file << "\n  ],\n  \"edges\": [\n";

    first = true;
    for (auto it = edges.begin(); it != edges.end(); ++it) {
      for (size_t i = 0; i < it->second.size(); ++i) {
        if (!first)
          file << ",\n";
        first = false;
        file << "    {\"parent\": " << it->first
             << ", \"child\": " << it->second[i] << "}";
      }
    }

    file << "\n  ]\n}\n";
    file.close();

    // Use absolute path for safety if possible, or relative to EXE
    // MOVEFILE_REPLACE_EXISTING ensures the operation is atomic
    MoveFileExA(tempFilename.c_str(), filename.c_str(), MOVEFILE_REPLACE_EXISTING);
  }

  map<DWORD, ProcessInfo> &getAllProcesses() { return nodes; }

  size_t getNodeCount() { return nodes.size(); }
  size_t getEdgeCount() { return edges.size(); }
};

// Helper Functions
string toLower(string s) {
  transform(s.begin(), s.end(), s.begin(), ::tolower);
  return s;
}

string getProcessPath(DWORD pid) {
  HANDLE hProcess =
      OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
  if (hProcess) {
    char path[MAX_PATH];
    DWORD size = GetModuleFileNameExA(hProcess, NULL, path, MAX_PATH);
    CloseHandle(hProcess);
    if (size > 0) {
      return string(path);
    }
  }
  return "";
}

// ==========================================
// DSA HELPERS: Process Metadata
// ==========================================
FILETIME getProcessCreationTime(DWORD pid) {
  FILETIME createTime, exitTime, kernelTime, userTime;
  HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
  if (hProcess) {
    GetProcessTimes(hProcess, &createTime, &exitTime, &kernelTime, &userTime);
    CloseHandle(hProcess);
  } else {
    memset(&createTime, 0, sizeof(FILETIME));
  }
  return createTime;
}

bool areFileTimesEqual(FILETIME t1, FILETIME t2) {
  return (t1.dwLowDateTime == t2.dwLowDateTime &&
          t1.dwHighDateTime == t2.dwHighDateTime);
}

vector<string> getLoadedModules(DWORD pid) {
  vector<string> modules;
  HANDLE hProcess =
      OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
  if (hProcess) {
    HMODULE hMods[1024];
    DWORD cbNeeded;
    if (EnumProcessModules(hProcess, hMods, sizeof(hMods), &cbNeeded)) {
      for (unsigned int i = 0; i < (cbNeeded / sizeof(HMODULE)); i++) {
        char szModName[MAX_PATH];
        if (GetModuleBaseNameA(hProcess, hMods[i], szModName,
                              sizeof(szModName) / sizeof(char))) {
          modules.push_back(string(szModName));
        }
      }
    }
    CloseHandle(hProcess);
  }
  return modules;
}
// ==========================================
// DSA COMPONENT: Hash Table (Signature DB)
// ==========================================
// Purpose: Deterministic O(1) lookup for known malware signatures
// (Simulating a YARA-style signature database)
// ==========================================
class SignatureDatabase {
private:
  unordered_map<string, string> malwareSignatures;
  unordered_map<string, int> riskScores;

public:
  SignatureDatabase() {
    // [SIMULATED] Loading signatures from a "database"
    // In a real system, these would effectively be Hash Keys of the file
    // content

    // RANSONWARE
    addSignature("wannacry.exe", "Ransomware:WannaCry", 100);
    addSignature("tasksche.exe", "Ransomware:General", 90);
    addSignature("cryptolocker.exe", "Ransomware:CryptoLocker", 100);

    // STEALERS
    addSignature("mimikatz.exe", "CredentialStealer:Mimikatz", 100);
    addSignature("procdump.exe", "Tool:ProcDump (Suspicious)", 60);
    addSignature("netcat.exe", "Tool:Netcat (Backdoor)", 80);
    addSignature("nc.exe", "Tool:Netcat (Backdoor)", 80);

    // C2 AGENTS
    addSignature("cobaltstrike.exe", "APT:CobaltStrike", 100);
    addSignature("metasploit.exe", "Framework:Metasploit", 90);
  }

  void addSignature(string processName, string threatType, int score) {
    // Store in Lowercase for case-insensitive lookup
    string lower = processName;
    transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
    malwareSignatures[lower] = threatType;
    riskScores[lower] = score;
  }

  // Returns threat name if found, empty string otherwise
  string checkSignature(const string &processName) {
    string lower = processName;
    transform(lower.begin(), lower.end(), lower.begin(), ::tolower);

    if (malwareSignatures.find(lower) != malwareSignatures.end()) {
      return malwareSignatures[lower];
    }
    return "";
  }

  int getScore(const string &processName) {
    string lower = processName;
    transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
    if (riskScores.find(lower) != riskScores.end()) {
      return riskScores[lower];
    }
    return 0;
  }
};
bool isWhitelisted(const string &path, const string &name) {
  string lowerPath = toLower(path);
  string lowerName = toLower(name);

  // 1. Critical System Processes (NEVER flag these unless specific signatures
  // match)
  if (lowerName == "svchost.exe")
    return true;
  if (lowerName == "services.exe")
    return true; // Spawns tons of children (normal)
  if (lowerName == "explorer.exe")
    return true;
  if (lowerName == "csrss.exe")
    return true;
  if (lowerName == "wininit.exe")
    return true;
  if (lowerName == "winlogon.exe")
    return true;
  if (lowerName == "lsass.exe")
    return true;
  if (lowerName == "smss.exe")
    return true;
  if (lowerName == "system")
    return true;
  if (lowerName == "registry")
    return true;
  if (lowerName == "dwm.exe")
    return true;
  if (lowerName == "memory compression")
    return true;

  // Tools that are safe by themselves but dangerous in chains
  // We whitelist them here to avoid "Suspicious Name" points,
  // but the Behavior Engine (Subgraph) will still catch them if they do bad
  // things.
  if (lowerName.find("cmd.exe") != string::npos)
    return true;
  if (lowerName == "powershell.exe")
    return true;
  if (lowerName == "conhost.exe")
    return true;

  // Common Browsers (High Child Count / Network is normal)
  if (lowerName == "opera.exe")
    return true;
  if (lowerName == "brave.exe")
    return true;
  if (lowerName == "chrome.exe")
    return true;
  if (lowerName == "firefox.exe")
    return true;
  if (lowerName == "msedge.exe")
    return true;

  // Dev Tools & Agent (Avoid flagging the environment we are building in!)
  if (lowerName.find("antigravity") != string::npos)
    return true;
  if (lowerName == "code.exe")
    return true; // VS Code
  if (lowerName == "cl.exe")
    return true; // MSVC Compiler
  if (lowerName == "link.exe")
    return true; // MSVC Linker
  if (lowerName == "msbuild.exe")
    return true;

  // Filter our own tools and python to avoid self-flagging
  if (lowerName.find("processmonitor") != string::npos ||
      lowerName.find("etw_demo") != string::npos ||
      lowerName.find("python") != string::npos) {
    return true;
  }

  if (lowerPath.find("c:\\windows\\") != string::npos ||
      lowerPath.find("c:\\program files\\") != string::npos) {
    return true;
  }

  return false;
}

bool isProcessSigned(const string &path) {
  string lowerPath = toLower(path);
  // Simple heuristic for "signed" (in real world check PE signature)
  if (lowerPath.find("c:\\windows\\system32") != string::npos ||
      lowerPath.find("c:\\windows\\syswow64") != string::npos) {
    return true;
  }
  return false;
}

// ==========================================
// DSA COMPONENT: Network Monitor
// ==========================================
class NetworkMonitor {
public:
  // Returns a set of PIDs that have active TCP connections
  static map<DWORD, int> getActiveConnections() {
    map<DWORD, int> netActivity;
    PMIB_TCPTABLE_OWNER_PID pTcpTable;
    DWORD dwSize = 0;

    // Initial call to get size
    GetExtendedTcpTable(NULL, &dwSize, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL,
                        0);

    pTcpTable = (PMIB_TCPTABLE_OWNER_PID)malloc(dwSize);
    if (pTcpTable == NULL)
      return netActivity;

    if (GetExtendedTcpTable(pTcpTable, &dwSize, FALSE, AF_INET,
                            TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
      for (DWORD i = 0; i < pTcpTable->dwNumEntries; i++) {
        DWORD pid = pTcpTable->table[i].dwOwningPid;
        DWORD port = ntohs((u_short)pTcpTable->table[i].dwRemotePort);

        // Track that this PID has network activity (store Remote Port)
        if (pid > 0) {
          netActivity[pid] = port;
        }
      }
    }

    free(pTcpTable);
    return netActivity;
  }
};

// ==========================================
// DSA COMPONENT: Detection Engine
// ==========================================
class DetectionEngine {
private:
  ProcessGraph &graph;
  BloomFilter knownThreats; // Probabilistic Check
  SignatureDatabase sigDB;  // Deterministic Hash Map Check

public:
  DetectionEngine(ProcessGraph &g) : graph(g) {
    // Bloom Filter is initialized in its constructor
  }

  // Masquerading Detection (Heuristic)
  // ---------------------------------------------------------
  // We check if a critical system process is running from the wrong parent.
  // E.g., 'svchost.exe' should mostly be spawned by 'services.exe'.
  // If it's spawned by 'explorer.exe' or 'cmd.exe', it's likely a fake.
  bool isMasquerading(ProcessInfo *proc, string &reason) {
    string name = toLower(proc->name);
    ProcessInfo *parent = graph.getProcess(proc->parentPid);
    string parentName = parent ? toLower(parent->name) : "";

    // Check 1: svchost.exe must act like a service
    if (name == "svchost.exe") {
      if (parentName != "services.exe") {
        reason =
            "CRITICAL: Fake svchost.exe detected (Wrong Parent: " + parentName +
            ")";
        return true;
      }
    }

    // Check 2: smss.exe is the Session Manager, must be strictly controlled
    if (name == "smss.exe") {
      if (proc->parentPid != 4) { // PID 4 is always System
        reason = "CRITICAL: Fake smss.exe (Parent not System)";
        return true;
      }
    }

    // Check 3: services.exe manages services, started by wininit
    if (name == "services.exe") {
      if (parentName != "wininit.exe") {
        reason = "CRITICAL: Fake services.exe (Parent not wininit)";
        return true;
      }
    }

    return false;
  }

  // ---------------------------------------------------------
  // Main Risk Calculation Logic
  // ---------------------------------------------------------
  // This function combines all our signals (Graph, Network, Signatures)
  // to give a single "Risk Score" (0-100).
  int calculateRiskScore(ProcessInfo *proc,
                         const map<DWORD, int> &netActivity) {
    if (!proc)
      return 0;

    int score = 0;
    string lowerName = toLower(proc->name);
    string lowerPath = toLower(proc->fullPath);

    // ==========================================
    // SMART LOGIC: Command Line Interpreters
    // (Fixes "User Initiated" False Positives)
    // ==========================================
    if (lowerName == "cmd.exe" || lowerName == "powershell.exe") {
      // Check 1: REVERSE SHELL (Network Connection)
      // A local shell should NEVER connect to the internet directly.
      // If it does, it's 99.9% a generic reverse shell payload.
      if (netActivity.count(proc->pid)) {
        proc->flagReason =
            "CRITICAL: Reverse Shell Detected (Shell to Network)";
        return 100;
      }

      // Check 2: USER INITIATED (Parent Verification)
      // If spawned by Explorer (Start Menu) or Dev Tools, it's safe.
      ProcessInfo *parent = graph.getProcess(proc->parentPid);
      if (parent) {
        string pName = toLower(parent->name);
        if (pName == "explorer.exe" || pName == "code.exe" || // VS Code
            pName == "devenv.exe" ||                          // Visual Studio
            pName.find("antigravity") != string::npos ||
            pName.find("processmonitor") != string::npos) {

          return 0; // SAFE (User Initiated)
        }
      }
    }

    // 1. Check our Signature Database (Hash Map - O(1))
    // If we know it's bad, we flag it immediately.
    string threatName = sigDB.checkSignature(proc->name);
    if (!threatName.empty()) {
      score = sigDB.getScore(proc->name);
      proc->flagReason = "CRITICAL: " + threatName + " (Signature Verified)";
      return score;
    }

    // 2. Behavior Check: Is it masquerading as a system file?
    string masqueradeReason;
    if (isMasquerading(proc, masqueradeReason)) {
      proc->flagReason = masqueradeReason;
      return 100; // This is a definitive sign of malware
    }

    // 3. Network Analysis (Context Aware)
    // If an unknown process starts talking to the internet, we get suspicious.
    if (netActivity.count(proc->pid)) {
      int port = netActivity.at(proc->pid);

      // Port 4444 (Metasploit), 6667 (IRC Botnet), 1337 (Script Kiddie)
      if (port == 4444 || port == 6667 || port == 1337) {
        score += 60;
        proc->flagReason =
            "HIGH RISK: Connection on known hack port " + to_string(port);
      } else if (!isWhitelisted(proc->fullPath, proc->name)) {
        // It's not Chrome/Edge, but it's using the network. Weird.
        score += 20;
        if (proc->flagReason.empty())
          proc->flagReason =
              "Medium: Unknown process making network connections";
      }
    }

    // 4. "Smart" Heuristics: Phishing & Droppers
    // Check for "Double Extensions" like invoice.pdf.exe
    if (lowerName.find(".pdf.exe") != string::npos ||
        lowerName.find(".docx.exe") != string::npos ||
        lowerName.find(".jpg.exe") != string::npos) {
      score += 90;
      proc->flagReason = "CRITICAL: Phishing Attempt (Double Extension)";
    }

    // Check for execution from Temp folders (typical dropper behavior)
    if (lowerPath.find("appdata\\local\\temp") != string::npos ||
        lowerPath.find("appdata\\roaming\\temp") != string::npos) {
      score += 40;
      if (proc->flagReason.empty())
        proc->flagReason = "Suspicious: Running from Temp folder";
    }

    // 5. Bloom Filter (Fast Probabilistic Check)
    // Used for bulk screening of known bad hashes/names
    if (knownThreats.possiblyContains(lowerName)) {
      score += 90;
      proc->flagReason = "CRITICAL: Potential threat (Bloom Filter Match)";
    }

    // 6. Generic Suspicious Names (Keyloggers, Injectors)
    if (lowerName.find("keylog") != string::npos ||
        lowerName.find("inject") != string::npos) {
      score += 50;
    }

    // 7. General Anomalies (Unsigned, Rapid Spawning)
    // We only check these if it's NOT a trusted system/browser process
    if (!proc->isSigned && !isWhitelisted(proc->fullPath, proc->name)) {
      score += 30;
      if (proc->flagReason.empty())
        proc->flagReason = "Suspicious: Unsigned process";
    }

    // "Botnet" check: Is it spawning children like crazy?
    if (proc->childCount > 10 && !isWhitelisted(proc->fullPath, proc->name)) {
      score += 60;
      if (proc->flagReason.empty())
        proc->flagReason =
            "HIGH RISK: Rapid process spawning (Potential Botnet)";
    }

    // 8. DLL Sideloading & Module Analysis [NEW]
    for (const string &mod : proc->loadedModules) {
      string lowerMod = toLower(mod);

      // Check 1: Sideloading in Shells
      if ((lowerName == "cmd.exe" || lowerName == "powershell.exe") &&
          (lowerMod == "ws2_32.dll" || lowerMod == "wininet.dll")) {
        score += 40;
        proc->flagReason = "SUSPICIOUS: Shell loaded networking DLL (" + mod +
                           ") - Potential Reverse Shell";
      }

      // Check 2: Load from Temp (Heuristic)
      // Since we only get names from GetModuleBaseName, we'd need full path for
      // better check. For now, we'll flag known suspicious module names often
      // dropped in temp.
      if (lowerMod == "cryptbase.dll" &&
          lowerPath.find("windows") == string::npos) {
        score += 30;
        proc->flagReason = "WARNING: Suspicious DLL location hijack detected";
      }
    }

    // 9. Parent-Child Relationship Analysis (Graph Edge check)
    // e.g., cmd.exe spawning powershell.exe is a common attack vector
    if (proc->parentPid != 0) {
      ProcessInfo *parent = graph.getProcess(proc->parentPid);
      if (parent) {
        string parentName = toLower(parent->name);
        if (parentName.find("cmd.exe") != string::npos &&
            lowerName.find("powershell.exe") != string::npos) {
          score += 50; // Moderate risk, will be escalated if part of a longer
                       // chain (see Subgraph Check)
          if (proc->flagReason.empty())
            proc->flagReason = "HIGH RISK: cmd detected spawning powershell";
        }
      }
    }

    return min(score, 100);
  }

  // ---------------------------------------------------------
  // Graph Pattern Matching (Advanced Behavioral Analysis)
  // ---------------------------------------------------------
  // We don't just look at single processes. We look for "Shapes" or "Chains"
  // in the graph. For example: Word -> Cmd -> Powershell is a 3-node chain.
  void detectSubgraphPatterns() {
    map<DWORD, ProcessInfo> &allProcs = graph.getAllProcesses();

    for (auto it = allProcs.begin(); it != allProcs.end(); ++it) {
      ProcessInfo &proc = it->second;
      string name = toLower(proc.name);

      // PATTERN 1: Office Macro Attack Chain
      // WinWord/Excel -> Cmd -> PowerShell
      if (name.find("powershell.exe") != string::npos) {
        ProcessInfo *parent = graph.getProcess(proc.parentPid);
        if (parent && toLower(parent->name).find("cmd.exe") != string::npos) {
          ProcessInfo *grandparent = graph.getProcess(parent->parentPid);
          if (grandparent) {
            string gpName = toLower(grandparent->name);
            if (gpName.find("winword.exe") != string::npos ||
                gpName.find("excel.exe") != string::npos ||
                gpName.find("outlook.exe") != string::npos) {

              // MATCH FOUND!
              proc.riskScore = 100;
              proc.flagReason =
                  "CRITICAL: Office Macro Attack Chain (Graph Pattern)";
              cout << "[ALERT] GRAPH PATTERN MATCH: Office Macro Attack "
                      "Detected (PID: "
                   << proc.pid << ")" << endl;

              // Taint the whole chain
              runTaintAnalysis(grandparent->pid); // Taint from the root!
            }
          }
        }
      }

      // PATTERN 2: Browser Drive-By Download/Shell
      // Chrome/Edge -> Cmd/PowerShell
      if (name.find("cmd.exe") != string::npos ||
          name.find("powershell.exe") != string::npos) {
        ProcessInfo *parent = graph.getProcess(proc.parentPid);
        if (parent) {
          string pName = toLower(parent->name);
          if (pName.find("chrome.exe") != string::npos ||
              pName.find("msedge.exe") != string::npos ||
              pName.find("firefox.exe") != string::npos) {

            proc.riskScore = 95;
            proc.flagReason = "CRITICAL: Browser Spawning Shell (Verify "
                              "Extension/User Action)";
            cout << "[ALERT] GRAPH PATTERN MATCH: Browser Shell Detected (PID: "
                 << proc.pid << ")" << endl;
          }
        }
      }
    }
  }

  // ---------------------------------------------------------
  // Taint Propagation Algorithm (BFS)
  // ---------------------------------------------------------
  // This uses Breadth-First Search to "Spread" the infection status
  // from a known bad process to all its children/descendants.
  // If the root is bad, the fruit is bad.
  void runTaintAnalysis(DWORD sourcePid) {
    ProcessInfo *source = graph.getProcess(sourcePid);
    if (!source)
      return;

    queue<DWORD> bfsQueue;
    bfsQueue.push(sourcePid);

    // Mark source as the origin of taint if not already set
    if (!source->isTainted) {
      source->isTainted = true;
      source->taintSourcePid = sourcePid;
    }

    while (!bfsQueue.empty()) {
      DWORD currentPid = bfsQueue.front();
      bfsQueue.pop();
      ProcessInfo *parent = graph.getProcess(currentPid);

      vector<DWORD> children = graph.getChildren(currentPid);
      for (DWORD childPid : children) {
        ProcessInfo *child = graph.getProcess(childPid);
        if (child && !child->isTainted) {
          child->isTainted = true;
          child->taintSourcePid = source->taintSourcePid;

          // Update Taint Chain
          if (parent) {
            child->taintChain = parent->taintChain + " -> " + child->name;
          }

          child->riskScore =
              max(child->riskScore, 50); // Inherit at least medium risk
          child->flagReason += " [TAINTED: Spawned by malicious ancestor]";

          bfsQueue.push(childPid); // Continue traversal

          cout << "[TAINT] Propagated taint to child: " << child->name
               << " (PID: " << childPid << ")" << endl;
        }
      }
    }
  }

  void analyzeAll() {
    // ==========================================
    // DSA COMPONENT: Priority Queue
    // ==========================================
    // Purpose: Efficiently process highest risk items first (Greedy approach)
    // ==========================================
    priority_queue<ProcessInfo> riskQueue;
    map<DWORD, ProcessInfo> &allProcs = graph.getAllProcesses();

    // 0. Update Network Activity Snapshot
    map<DWORD, int> netActivity = NetworkMonitor::getActiveConnections();

    // 1. Run Graph Pattern Matching (Update scores based on subgraphs)
    detectSubgraphPatterns();

    // 2. Calculate Scores and populate Priority Queue
    for (auto it = allProcs.begin(); it != allProcs.end(); ++it) {
      ProcessInfo &proc = it->second;

      // [NEW] Refresh modules periodically
      proc.loadedModules = getLoadedModules(proc.pid);

      // Skip safe whitelisted stuff to reduce noise
      if (isWhitelisted(proc.fullPath, proc.name))
        continue;

      proc.riskScore = calculateRiskScore(&proc, netActivity);

      if (proc.riskScore > 0) {
        riskQueue.push(proc);
      }
    }

    // 3. Process Top Risks
    cout << "\n--- Risk Analysis Cycle (Top 5 Risks) ---" << endl;
    int count = 0;
    while (!riskQueue.empty() && count < 5) {
      ProcessInfo highRiskProc = riskQueue.top();
      riskQueue.pop();

      // If critical, trigger Taint Analysis on this node
      if (highRiskProc.riskScore >= 70) {
        cout << "[ALERT] CRITICAL: " << highRiskProc.name
             << " (PID: " << highRiskProc.pid << ")" << endl;
        runTaintAnalysis(highRiskProc.pid);
      }

      count++;
    }
  }
};

void monitorProcesses(ProcessGraph &graph, DetectionEngine &detector) {
  HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (hSnapshot == INVALID_HANDLE_VALUE)
    return;

  PROCESSENTRY32 pe32;
  pe32.dwSize = sizeof(PROCESSENTRY32);

  set<DWORD> currentPIDs;

  if (Process32First(hSnapshot, &pe32)) {
    do {
      currentPIDs.insert(pe32.th32ProcessID);

      if (!graph.processExists(pe32.th32ProcessID)) {
        // New Process Logic
        ProcessInfo proc;
        proc.pid = pe32.th32ProcessID;
        proc.parentPid = pe32.th32ParentProcessID;
        proc.name = string(pe32.szExeFile);
        proc.fullPath = getProcessPath(pe32.th32ProcessID);
        proc.creationTime = getProcessCreationTime(proc.pid);
        proc.loadedModules = getLoadedModules(proc.pid);
        proc.taintChain = proc.name;

        proc.firstSeen = time(NULL);
        proc.childCount = 0;
        proc.isSigned = isProcessSigned(proc.fullPath);

        // Init flags
        proc.flagged = false;
        proc.isTainted = false;
        proc.taintSourcePid = 0;
        proc.riskScore = 0;
        proc.flagReason = "";

        graph.addProcess(proc);

        // Console Log (Simulated ETW Event: Process Start)
        if (!isWhitelisted(proc.fullPath, proc.name)) {
          cout << "[EVENT] Process Created: " << proc.name
               << " (PID: " << proc.pid << ")" << endl;
        }
      } else {
        // [NEW] PID Reuse Check: If PID exists but creation time is different,
        // it's a new process
        ProcessInfo *existing = graph.getProcess(pe32.th32ProcessID);
        FILETIME currentCreation = getProcessCreationTime(pe32.th32ProcessID);

        if (!areFileTimesEqual(existing->creationTime, currentCreation)) {
          graph.removeProcess(pe32.th32ProcessID);
          // It will be re-added as a new process in the next run or if we loop
          // differently. For simplicity, we just remove and let the next cycle
          // catch it.
        }
      }
    } while (Process32Next(hSnapshot, &pe32));
  }

  CloseHandle(hSnapshot);

  // Cleanup dead processes
  map<DWORD, ProcessInfo> &allProcs = graph.getAllProcesses();
  vector<DWORD> toRemove;

  for (auto it = allProcs.begin(); it != allProcs.end(); ++it) {
    if (currentPIDs.find(it->first) == currentPIDs.end()) {
      toRemove.push_back(it->first);
      // Console Log (Simulated ETW Event: Process Stop)
      // cout << "[EVENT] Process Terminated: " << it->second.name << endl;
    }
  }

  for (DWORD pid : toRemove) {
    graph.removeProcess(pid);
  }
}

void showStartupBanner() {
  cout << "==========================================================" << endl;
  cout << "  ____   ____    _        _____ ____  ____  " << endl;
  cout << " |  _ \\ / ___|  / \\      | ____|  _ \\|  _ \\ " << endl;
  cout << " | | | |\\___ \\ / _ \\     |  _| | | | | |_) |" << endl;
  cout << " | | | | ___) / ___ \\    | |___| |_| |  _ < " << endl;
  cout << " |____/ |____/_/   \\_\\   |_____|____/|_| \\_\\" << endl;
  cout << "                                                    " << endl;
  cout << "      ENDPOINT DETECTION & RESPONSE SYSTEM v2.0     " << endl;
  cout << "==========================================================" << endl;
  cout << "[*] Initializing Behavior Engine..." << endl;
  cout << "[*] Loading Signature DB (Hash Map)..." << endl;
  cout << "[*] Setting up BFS Taint Analysis..." << endl;
  cout << "[*] System Ready. Monitoring Active." << endl << endl;
}

int main() {
  showStartupBanner();

  ProcessGraph graph;
  DetectionEngine detector(graph);

  int iteration = 0;

  while (true) {
    monitorProcesses(graph, detector);

    if (iteration % 5 == 0) { // Analyze every 5 cycles
      detector.analyzeAll();
    }

    // Using relative path to data folder
    graph.exportToJSON("..\\data\\processes.json");

    iteration++;
    Sleep(1000); // Polling interval
  }

  return 0;
}