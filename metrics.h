// Counts what happened to legit vs attack packets, then derives the proposal's metrics.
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

   