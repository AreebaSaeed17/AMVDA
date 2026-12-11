/*
reads the csv file (one row = one FLOW) and rebuilds individual pkts from it.
  - make as many packets as the flow's "Total Fwd Packets"
  - spread them evenly across the flow's "Flow Duration"
  - copy the Source IP and the Label (BENIGN or attack) onto every packet

 out of all the cols, only 5 are needed
*/
#pragma once
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cmath>
#include <fstream>
#include <string>
#include <vector>
#include <unordered_set>
#include <algorithm>
#include "packet.h"

typedef std::vector<Packet> PacketList;

struct DatasetOptions {
    size_t maxPackets = 5000000;   // stop starting new flows once we have this many packets
    int    stride     = 1;         // keep every Nth valid flow (2 = half the flows)
};

struct DatasetStats {
    long   rowsRead = 0, rowsSkipped = 0, flowsUsed = 0;
    size_t benignPackets = 0, attackPackets = 0;
    size_t benignIPs = 0, attackIPs = 0;
    double duration = 0.0;         // seconds from first to last packet

    void print() const {
        std::printf("dataset: %ld rows read, %ld skipped, %ld flows used\n", rowsRead, rowsSkipped, flowsUsed);
        std::printf("         packets: %zu benign + %zu attack = %zu   over %.1f s\n",
                    benignPackets, attackPackets, benignPackets + attackPackets, duration);
        std::printf("         distinct source IPs: %zu benign, %zu attack\n", benignIPs, attackIPs);
        if (duration > 0)
            std::printf("         average rate: %.0f benign pkt/s, %.0f attack pkt/s\n",
                        benignPackets / duration, attackPackets / duration);
    }
};

// helper functions
inline std::string trim(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) ++a;
    while (b > a && (s[b-1] == ' ' || s[b-1] == '\t' || s[b-1] == '\r' || s[b-1] == '\n')) --b;
    return s.substr(a, b - a);
}

inline std::string lower(std::string s) {
    for (char& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

// Split one CSV line at the commas.
inline std::vector<std::string> splitCSV(const std::string& line) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : line) {
        if (c == ',') { out.push_back(cur); cur.clear(); }
        else cur += c;
    }
    out.push_back(cur);
    return out;
}

// "192.168.1.5" -> one 32-bit number. Returns false if it is not a plain IPv4 address.
inline bool parseIPv4(const std::string& s, uint32_t& ip) {
    unsigned a, b, c, d;
    char extra;
    if (std::sscanf(s.c_str(), "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) != 4) return false;
    if (a > 255 || b > 255 || c > 255 || d > 255) return false;
    ip = (a << 24) | (b << 16) | (c << 8) | d;
    return true;
}

// Number of days since 1970-01-01 for a calendar date (a standard algorithm, so we do not
// depend on the operating system's time functions).
inline long daysFromCivil(long y, unsigned m, unsigned d) {
    y -= (m <= 2);
    long era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (long)doe - 719468;
}

// "2018-12-01 10:51:39.813124" -> seconds (as a decimal number).
inline bool parseTimestamp(const std::string& s, double& seconds) {
    int Y, M, D, h, mi;
    double sec;
    if (std::sscanf(s.c_str(), "%d-%d-%d %d:%d:%lf", &Y, &M, &D, &h, &mi, &sec) != 6) return false;
    seconds = daysFromCivil(Y, M, D) * 86400.0 + h * 3600.0 + mi * 60.0 + sec;
    return true;
}

inline bool parseNumber(const std::string& s, double& v) {
    std::string t = trim(s);
    if (t.empty()) return false;
    char* end = nullptr;
    v = std::strtod(t.c_str(), &end);
    return end != t.c_str() && *end == '\0' && std::isfinite(v);
}

// Find a column by any of several accepted names (compared without spaces/case).
inline int findColumn(const std::vector<std::string>& header, const std::vector<std::string>& names) {
    for (size_t i = 0; i < header.size(); ++i) {
        std::string h = lower(trim(header[i]));
        for (const std::string& n : names)
            if (h == n) return (int)i;
    }
    return -1;
}

// the parser
// Fills `out` with packets (times start at 0). Returns false and sets `err` on a file/header problem.
inline bool loadDataset(const std::string& path, const DatasetOptions& opt,
                        PacketList& out, DatasetStats& st, std::string& err) {
    std::ifstream in(path);
    if (!in) { err = "cannot open " + path; return false; }

    std::string line;
    if (!std::getline(in, line)) { err = "file is empty"; return false; }
    std::vector<std::string> header = splitCSV(line);

    int cIP   = findColumn(header, {"source ip", "src ip"});
    int cPort = findColumn(header, {"destination port", "dst port", "dport"});
    int cTime = findColumn(header, {"timestamp"});
    int cDur  = findColumn(header, {"flow duration"});
    int cPkts = findColumn(header, {"total fwd packets", "tot fwd pkts", "total fwd packet"});
    int cLab  = findColumn(header, {"label"});
    if (cIP < 0 || cTime < 0 || cDur < 0 || cPkts < 0 || cLab < 0) {
        err = "header is missing one of: Source IP, Timestamp, Flow Duration, Total Fwd Packets, Label";
        return false;
    }
    int needCols = std::max(std::max(cIP, cTime), std::max(std::max(cDur, cPkts), cLab)) + 1;

    std::unordered_set<uint32_t> benignIPs, attackIPs;
    long validFlows = 0;
    double firstTime = 0.0;
    bool haveFirst = false;

    while (std::getline(in, line)) {
        if (out.size() >= opt.maxPackets) break;
        ++st.rowsRead;

        std::vector<std::string> f = splitCSV(line);
        uint32_t ip; double start, durUs, npk;
        bool ok = (int)f.size() >= needCols
               && parseIPv4(trim(f[cIP]), ip)
               && parseTimestamp(trim(f[cTime]), start)
               && parseNumber(f[cDur], durUs)
               && parseNumber(f[cPkts], npk)
               && npk >= 1;
        if (!ok) { ++st.rowsSkipped; continue; }       // also skips repeated header lines

        if ((validFlows++ % opt.stride) != 0) continue; // keep every Nth flow

        bool attack = lower(trim(f[cLab])) != "benign";
        double dur = durUs > 0 ? durUs / 1e6 : 0.0;     // microseconds -> seconds
        long n = (long)npk;

        uint16_t dport = 0;
        if (cPort >= 0 && cPort < (int)f.size()) {
            double portVal = 0.0;
            if (parseNumber(f[cPort], portVal) && portVal >= 0.0 && portVal <= 65535.0) {
                dport = static_cast<uint16_t>(portVal);
            }
        }

        for (long i = 0; i < n; ++i) {                  // evenly spaced inside the flow
            Packet pkt;
            pkt.time     = start + dur * i / n;
            pkt.srcIP    = ip;
            pkt.isAttack = attack;
            pkt.dstPort  = dport;
            out.push_back(pkt);
        }

        (attack ? attackIPs : benignIPs).insert(ip);
        (attack ? st.attackPackets : st.benignPackets) += n;
        ++st.flowsUsed;
        if (!haveFirst || start < firstTime) { firstTime = start; haveFirst = true; }
    }

    // Shift so the earliest flow starts at t = 0 (absolute dates would be huge numbers).
    double last = 0.0;
    for (Packet& p : out) { p.time -= firstTime; last = std::max(last, p.time); }
    st.duration = last;
    st.benignIPs = benignIPs.size();
    st.attackIPs = attackIPs.size();
    return true;
}
