// metrics.h
// Everything we measure about one simulation run. These map to the proposal's metrics:
//   1 legit throughput        2 false-positive rate      3 mitigation latency
//   4 attack drop rate        5 memory                   6 processing time
//   7 Jain's fairness index
// plus a per-second time series (for the graphs) and CSV writers.
#pragma once
#include <cstdio>
#include <cmath>
#include <string>
#include <vector>
#include <unordered_map>
#include <algorithm>
#include <utility>
#include "packet.h"

struct Metrics {
    // ---- plain counters ----
    long legitArrived = 0, legitAccepted = 0;
    long attackArrived = 0, attackDropped = 0;

    // ---- filled in by runSimulation() ----
    std::string policerName;
    size_t trackingBytes = 0;        // metric 5: memory of the tracking structure
    double nsPerPacket = 0.0;        // metric 6: average processing time per packet
    long   packetsProcessed = 0;

    // ---- per-second time series (index 0 = first second of the run) ----
    struct Second { long legitArrived = 0, legitAccepted = 0, attackArrived = 0, attackAccepted = 0; };
    std::vector<Second> series;

    // Called once per packet. `policyDrop` = it was dropped EARLY by the policy
    // (not merely because the queue was full). Only the proposed policer ever sets it.
    void record(const Packet& p, bool accepted, bool policyDrop = false) {
        if (!haveBase_) { baseTime_ = p.time; haveBase_ = true; }
        long sec = (long)std::floor(p.time - baseTime_);
        if (sec < 0) sec = 0;
        if ((size_t)sec >= series.size()) series.resize(sec + 1);
        Second& s = series[sec];

        if (p.isAttack) {
            ++attackArrived;  if (!accepted) ++attackDropped;
            ++s.attackArrived; if (accepted) ++s.attackAccepted;
            if (!haveAttack_) { attackStart_ = p.time; haveAttack_ = true; }
            auto it = attackFirstDrop_.find(p.srcIP);
            if (it == attackFirstDrop_.end()) it = attackFirstDrop_.insert({p.srcIP, -1.0}).first;
            if (policyDrop && it->second < 0) it->second = p.time;     // first early drop of this IP
        } else {
            ++legitArrived;  if (accepted) ++legitAccepted;
            ++s.legitArrived; if (accepted) ++s.legitAccepted;
            std::pair<long, long>& e = legitPerIP_[p.srcIP];            // (arrived, accepted)
            ++e.first; if (accepted) ++e.second;
        }
    }

    // ---- metrics 1, 2, 4 ----
    double legitThroughput()   const { return legitArrived ? 100.0 * legitAccepted / legitArrived : 0.0; }
    double falsePositiveRate() const { return legitArrived ? 100.0 * (legitArrived - legitAccepted) / legitArrived : 0.0; }
    double attackDropRate()    const { return attackArrived ? 100.0 * attackDropped / attackArrived : 0.0; }

    // ---- metric 3: mitigation latency ----
    // For every attacker IP that got an early drop: (time of its first early drop) - (time the
    // attack began = the first attack packet). Returns -1 if no attacker IP was ever early-dropped.
    double mitigationFirst() const {            // fastest reaction to any attacker
        double best = -1;
        for (auto& kv : attackFirstDrop_)
            if (kv.second >= 0) { double l = kv.second - attackStart_; if (best < 0 || l < best) best = l; }
        return best;
    }
    double mitigationMean() const {             // average over the attacker IPs that were caught
        double sum = 0; long n = 0;
        for (auto& kv : attackFirstDrop_)
            if (kv.second >= 0) { sum += kv.second - attackStart_; ++n; }
        return n ? sum / n : -1.0;
    }
    // Share of attacker IPs that were ever early-dropped (0..100).
    double attackersCaughtPct() const {
        if (attackFirstDrop_.empty()) return 0.0;
        long n = 0;
        for (auto& kv : attackFirstDrop_) if (kv.second >= 0) ++n;
        return 100.0 * n / attackFirstDrop_.size();
    }

    // ---- metric 7: Jain's fairness index over legitimate sources ----
    // x_i = share of source i's packets that got through.  J = (sum x)^2 / (n * sum x^2)
    // 1.0 = every legit source treated equally; near 1/n = a few sources get everything.
    double jainFairness() const {
        double sum = 0, sumSq = 0; long n = 0;
        for (auto& kv : legitPerIP_) {
            double x = (double)kv.second.second / kv.second.first;
            sum += x; sumSq += x * x; ++n;
        }
        return (n && sumSq > 0) ? (sum * sum) / (n * sumSq) : 0.0;
    }

    // ---- printing ----
    void print(const char* label) const {          // one line (kept for the older tests)
        std::printf("%-22s legit throughput: %6.2f%%  false-positive: %6.2f%%  attack drop: %6.2f%%\n",
                    label, legitThroughput(), falsePositiveRate(), attackDropRate());
    }
    void printAll(const char* label) const {       // everything
        print(label);
        std::printf("%-22s fairness (Jain): %.4f   memory: %.1f KB   time: %.0f ns/packet\n",
                    "", jainFairness(), trackingBytes / 1024.0, nsPerPacket);
        if (mitigationFirst() < 0)
            std::printf("%-22s mitigation latency: n/a (no early drops)\n", "");
        else
            std::printf("%-22s mitigation latency: first %.2f s, mean %.2f s, %.1f%% of attacker IPs caught\n",
                        "", mitigationFirst(), mitigationMean(), attackersCaughtPct());
    }

    // ---- CSV output ----
    static void writeSummaryHeader(FILE* f) {
        std::fprintf(f, "label,algorithm,seed,legit_throughput,false_positive,attack_drop,"
                        "mitigation_first_s,mitigation_mean_s,attackers_caught_pct,jain,memory_bytes,ns_per_packet\n");
    }
    void writeSummaryRow(FILE* f, const std::string& label, const std::string& algo, unsigned seed) const {
        std::fprintf(f, "%s,%s,%u,%.4f,%.4f,%.4f,%.4f,%.4f,%.2f,%.6f,%zu,%.1f\n",
                     label.c_str(), algo.c_str(), seed, legitThroughput(), falsePositiveRate(), attackDropRate(),
                     mitigationFirst(), mitigationMean(), attackersCaughtPct(), jainFairness(),
                     trackingBytes, nsPerPacket);
    }
    bool writeTimeSeries(const std::string& path) const {
        FILE* f = std::fopen(path.c_str(), "w");
        if (!f) return false;
        std::fprintf(f, "second,legit_arrived,legit_accepted,attack_arrived,attack_accepted,legit_throughput\n");
        for (size_t i = 0; i < series.size(); ++i) {
            const Second& s = series[i];
            double thr = s.legitArrived ? 100.0 * s.legitAccepted / s.legitArrived : 100.0;
            std::fprintf(f, "%zu,%ld,%ld,%ld,%ld,%.2f\n", i, s.legitArrived, s.legitAccepted,
                         s.attackArrived, s.attackAccepted, thr);
        }
        std::fclose(f);
        return true;
    }

private:
    bool   haveBase_ = false;   double baseTime_ = 0.0;
    bool   haveAttack_ = false; double attackStart_ = 0.0;
    std::unordered_map<uint32_t, double> attackFirstDrop_;               // attacker IP -> time of first early drop (-1 = never)
    std::unordered_map<uint32_t, std::pair<long, long>> legitPerIP_;     // legit IP -> (arrived, accepted)
};
