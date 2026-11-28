// simulator.h
// The simulation loop. Feed time-sorted packets to any Policer and collect metrics.
#pragma once
#include <vector>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include "policer.h"
#include "metrics.h"

// If `log` is not null, every packet's fate is written to it as a CSV line:
//   time,srcIP,isAttack,decision      decision = accepted | policy_drop | queue_drop
inline Metrics runSimulation(Policer& policer, std::vector<Packet> packets, FILE* log = nullptr) {
    // packets MUST be processed in time order
    std::sort(packets.begin(), packets.end(),
              [](const Packet& a, const Packet& b) { return a.time < b.time; });

    // Pass 1 (timed): only the policer runs. 0 = accepted, 1 = policy drop, 2 = queue drop.
    std::vector<char> fate(packets.size());
    auto t0 = std::chrono::steady_clock::now();
    for (size_t i = 0; i < packets.size(); ++i) {
        bool ok = policer.admit(packets[i]);
        fate[i] = ok ? 0 : (policer.lastDropWasPolicy() ? 1 : 2);
    }
    auto t1 = std::chrono::steady_clock::now();

    // Pass 2: record the results (not part of the timing).
    Metrics m;
    if (log) std::fprintf(log, "time,srcIP,isAttack,decision\n");
    static const char* NAMES[] = {"accepted", "policy_drop", "queue_drop"};
    for (size_t i = 0; i < packets.size(); ++i) {
        m.record(packets[i], fate[i] == 0, fate[i] == 1);
        if (log) std::fprintf(log, "%.6f,%u,%d,%s\n", packets[i].time, packets[i].srcIP,
                              packets[i].isAttack ? 1 : 0, NAMES[(int)fate[i]]);
    }

    m.policerName = policer.name();
    m.trackingBytes = policer.trackingMemoryBytes();
    m.packetsProcessed = (long)packets.size();
    if (!packets.empty())
        m.nsPerPacket = std::chrono::duration<double, std::nano>(t1 - t0).count() / packets.size();
    return m;
}
