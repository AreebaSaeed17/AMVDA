#pragma once
#include <random>
#include <string>
#include "policer.h"
#include "ip_queue.h"

struct ChokeParams {
    size_t capacity = 50;
    double leakRate = 200.0;
    double minFrac  = 0.25;    // compare only when the queue holds at least this fraction
    unsigned seed   = 4242;
};

class ChokePolicer : public Policer {
    ChokeParams params_;
    IpQueue q_;
    size_t minLen_;
    std::mt19937 rng_;
    bool lastPolicyDrop_ = false;
    bool evicted_ = false;
    uint32_t evictedIp_ = 0;
    

public:
    explicit ChokePolicer(const ChokeParams& p)
    : params_(p), q_(p.capacity, p.leakRate),
      minLen_((size_t)(p.minFrac * p.capacity) < 1 ? 1 : (size_t)(p.minFrac * p.capacity)),
      rng_(p.seed) {}

    std::string name() const override { return "CHOKe"; }

    bool admit(const Packet& p) override {
        evicted_ = false;
        lastPolicyDrop_ = false;
        q_.leak(p.time);

        if (!q_.q.empty() && q_.size() >= minLen_) {
            std::uniform_int_distribution<size_t> pick(0, q_.size() - 1);
            size_t idx = pick(rng_);                          // a random packet in the queue
            if (q_.q[idx] == p.srcIP) {                       // same source: drop both
                q_.q.erase(q_.q.begin() + idx);
                evicted_ = true; evictedIp_ = p.srcIP;        // the matched packet was already in the queue
                lastPolicyDrop_ = true;                       
                return false;
            }
        }
        return q_.enqueue(p.srcIP);
    }

    bool lastDropWasPolicy() const override { return lastPolicyDrop_; }
    bool lastEvictedIP(uint32_t& ip) const override { ip = evictedIp_; return evicted_; }
    size_t trackingMemoryBytes() const override { return params_.capacity * sizeof(uint32_t); }
};