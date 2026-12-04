#pragma once
#include <unordered_map>
#include <string>
#include <cstddef>
#include <cstdint>
#include "policer.h"
#include "leaky_bucket.h"

struct StaticParams {
    size_t capacity   = 50;
    double leakRate   = 200.0;
    double windowSize = 1.0;     // seconds per window
    long   limit      = 5;       // max packets per IP per window
};

class StaticLimiter : public Policer {
    StaticParams params_;
    LeakyBucket bucket_;
    std::unordered_map<uint32_t, long> counts_;   // one entry per IP seen in this window
    double windowEnd_ = 0.0;
    bool started_ = false;
    bool lastPolicyDrop_ = false;
    size_t peakEntries_ = 0;                      // largest map size seen

public:
    explicit StaticLimiter(const StaticParams& p)
    : params_(p), bucket_(p.capacity, p.leakRate) {}

    std::string name() const override { return "Static per-IP limiter"; }

    bool admit(const Packet& p) override {
        lastPolicyDrop_ = false;
        if (!started_) { windowEnd_ = p.time + params_.windowSize; started_ = true; }
        while (p.time >= windowEnd_) {             // new window: forget all counts
            counts_.clear();
            windowEnd_ += params_.windowSize;
        }

        long& c = counts_[p.srcIP];
        ++c;
        if (counts_.size() > peakEntries_) peakEntries_ = counts_.size();

        if (c > params_.limit) {                   // over the limit: early drop
            lastPolicyDrop_ = true;
            return false;
        }
        return bucket_.enqueue(p);                 // else the bucket decides
    }

    bool lastDropWasPolicy() const override { return lastPolicyDrop_; }

    // estimate: key + counter per entry, at the peak (ignores map overhead, so it is a lower bound)
    size_t trackingMemoryBytes() const override {
        return peakEntries_ * (sizeof(uint32_t) + sizeof(long));
    }
};