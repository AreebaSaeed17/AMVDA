// The defines the classical Leaky Bucket as a Policer
// no calculated thinking, just tail-drop when full.
#pragma once
#include "policer.h"
#include "leaky_bucket.h"

// this inherits the policer class
class BaselinePolicer : public Policer {
public:

    // constructor 
    BaselinePolicer(size_t capacity, double leakRate) : bucket_(capacity, leakRate) {}

    // overrides both the inherited funcs
    // overrides admitting func by using the enqueue logic defined earlier for leaky bucket
    // displays its name by printing "Baseline"  

    bool admit(const Packet& p) override { return bucket_.enqueue(p); }
    std::string name() const override { return "Baseline LeakyBucket"; }
private:
    LeakyBucket bucket_;
};
