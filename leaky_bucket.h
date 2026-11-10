#pragma once
#include <deque>
#include <cstddef>
#include "packet.h"


class LeakyBucket {
public:

    // List initializer {constructor}

    // capacity = max packets the queue can hold
    // leakRate = packets released per simulated second
    LeakyBucket(size_t capacity, double leakRate)

        : capacity_(capacity), leakRate_(leakRate),
          lastTime_(0.0), leakCredit_(0.0) {}


    // Try to add a packet {passed as input arg}
                // Returns true if accepted, false if tail-dropped

    // first drain time or let it pass, this way old pkts leak out
    // after that, if queue gets full start tail dropping the pkts
                // tail drop means that the new pkt coming at the tail gets dropped
    // if the queue is still not full, simply accept the pkts
    bool enqueue(const Packet& p) {
        drain(p.time);                       
        if (queue_.size() >= capacity_)      
            return false;
        queue_.push_back(p);                
        return true;
    }

    // helper funcs 
    size_t size() const     { return queue_.size(); }
    size_t capacity() const { return capacity_; }
    double leakRate() const { return leakRate_; }

private:
    // We don't simulate every leak as an event. Instead, whenever a packet arrives,
    // we work out how many packets SHOULD have leaked since the last arrival.
    void drain(double now) {
        double elapsed = now - lastTime_;
        lastTime_ = now;

        leakCredit_ += elapsed * leakRate_;       // e.g. 0.5s * 10 pkts/s = 5 credits
        size_t toLeak = static_cast<size_t>(leakCredit_); // whole packets only
        leakCredit_ -= toLeak;                    // keep the fractional part for next time

        while (toLeak > 0 && !queue_.empty()) {
            queue_.pop_front();                   // FIFO: oldest leaves first
            --toLeak;
        }

        // IMPORTANT: an empty bucket can't "save up" leaking for later.
        // Without this, a long idle period would let a later burst through unrealistically.
        if (queue_.empty())
            leakCredit_ = 0.0;
    }

    size_t capacity_;
    double leakRate_;
    double lastTime_;
    double leakCredit_;          // fractional packets owed to the output
    std::deque<Packet> queue_;
};
