// implementation of the red functionality
#pragma once
#include <random>
#include <string>
#include "policer.h"
#include "ip_queue.h"

struct RedParams {
    size_t capacity = 50;
    double leakRate = 200.0;
    double minFrac  = 0.25;    // minth = 25% of capacity
    double maxFrac  = 0.75;    // maxth = 75% of capacity
    double maxP     = 0.1;     // drop probability just below maxth
    double wq       = 0.01;    // weight of the newest queue length in the average
    unsigned seed   = 4242;
};

class RedPolicer : public Policer {
    RedParams params_;
    IpQueue q_;
    double avg_ = 0.0;
    std::mt19937 rng_;
    std::uniform_real_distribution<double> coin_{0.0, 1.0};
    bool lastPolicyDrop_ = false;

public:
    explicit RedPolicer(const RedParams& p) : params_(p), q_(p.capacity, p.leakRate), rng_(p.seed) {}

    std::string name() const override { return "RED"; }

    bool admit(const Packet& p) override {
        lastPolicyDrop_ = false;
        q_.leak(p.time);
        avg_ = (1.0 - params_.wq) * avg_ + params_.wq * (double)q_.size();   // average queue length

        double minth = params_.minFrac * params_.capacity;
        double maxth = params_.maxFrac * params_.capacity;
        double prob = 0.0;
        if (avg_ >= maxth) prob = 1.0;
        else if (avg_ > minth) prob = params_.maxP * (avg_ - minth) / (maxth - minth);

        if (prob > 0.0 && coin_(rng_) < prob) { lastPolicyDrop_ = true; return false; }
        return q_.enqueue(p.srcIP);            // can still be tail-dropped if the queue is full
    }

    bool lastDropWasPolicy() const override { return lastPolicyDrop_; }
    size_t trackingMemoryBytes() const override { return 0; }   // keeps no per-IP state
};