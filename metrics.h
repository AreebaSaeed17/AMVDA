// Counts what happened to legit vs attack packets, then derives the proposal's metrics
#pragma once
#include <cstdio>
#include "packet.h"

struct Metrics {
    long legitArrived = 0, legitAccepted = 0;
    long attackArrived = 0, attackDropped = 0;

    // record the number of accepted and dropped pkts
    void record(const Packet& p, bool accepted) {
        if (p.isAttack) {
            ++attackArrived;
            if (!accepted) ++attackDropped;
        } else {
            ++legitArrived;
            if (accepted) ++legitAccepted;
        }
    }

    // all of the following calculate throughput and if there are no such pkts, defaults to 0

    // Metric 1: % of legit packets that were let in
    double legitThroughput() const { 
        return legitArrived ? 100.0 * legitAccepted / legitArrived : 0.0; 
    }
    // Metric 2: % of legit packets wrongly dropped 
    double falsePositiveRate() const { 
        return legitArrived ? 100.0 * (legitArrived - legitAccepted) / legitArrived : 0.0; 
    }
    // Metric 3: % of attack packets dropped
    double attackDropRate() const { 
        return attackArrived ? 100.0 * attackDropped / attackArrived : 0.0; 
    }

    void print(const char* label) const {
        std::printf("%-22s legit throughput: %6.2f%%  false-positive: %6.2f%%  attack drop: %6.2f%%\n",
                    label, legitThroughput(), falsePositiveRate(), attackDropRate());
    }
};

   