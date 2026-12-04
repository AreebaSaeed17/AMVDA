#pragma once
#include <algorithm>
#include <deque>
#include <unordered_map>
#include <string>
#include <cstddef>
#include <cstdint>
#include "policer.h"

struct DrrParams {
    size_t capacity = 50;      // total packets buffered, shared by all IPs
    double leakRate = 200.0;
};

class DrrPolicer : public Policer {
    DrrParams params_;
    std::unordered_map<uint32_t, size_t> len_;   // packets waiting per IP (only IPs that have some)
    std::deque<uint32_t> active_;                // IPs in round-robin order
    size_t total_ = 0;
    double credit_ = 0.0, last_ = 0.0;
    bool init_ = false;
    size_t peakFlows_ = 0;
    bool evicted_ = false;
    uint32_t evictedIp_ = 0;

    void serve(double now) {                     // release packets for the time that has passed
        if (!init_) { last_ = now; init_ = true; }
        credit_ += (now - last_) * params_.leakRate;
        last_ = now;
        while (credit_ >= 1.0 && total_ > 0) {
            uint32_t ip = active_.front(); active_.pop_front();   // next IP's turn
            auto it = len_.find(ip);
            if (--(it->second) == 0) len_.erase(it);              // its queue is empty now
            else active_.push_back(ip);                           // back to the end of the line
            --total_;
            credit_ -= 1.0;
        }
        if (total_ == 0) credit_ = 0.0;
    }

public:
    explicit DrrPolicer(const DrrParams& p) : params_(p) {}

    std::string name() const override { return "DRR"; }

    bool admit(const Packet& p) override {
        evicted_ = false;                                         
        serve(p.time);
        if (total_ >= params_.capacity) {                          // buffer full
            uint32_t longest = 0; size_t longestLen = 0;
            for (auto& kv : len_) if (kv.second > longestLen) { longest = kv.first; longestLen = kv.second; }
            auto own = len_.find(p.srcIP);
            size_t ownLen = (own == len_.end()) ? 0 : own->second;
            if (ownLen >= longestLen) return false;                // the sender itself has the longest queue: drop the arrival
            auto it = len_.find(longest);  
                              
            evicted_ = true;                      // otherwise drop one from the longest queue
            evictedIp_ = longest;                 // a packet of the longest queue is thrown out                  
            if (--(it->second) == 0) {
                len_.erase(it);
                active_.erase(std::find(active_.begin(), active_.end(), longest));
            }
            --total_;
        }

        size_t& l = len_[p.srcIP];
        if (l == 0) active_.push_back(p.srcIP);
        ++l;
        ++total_;
        if (len_.size() > peakFlows_) peakFlows_ = len_.size();
        return true;
    }

    bool lastDropWasPolicy() const override { return false; }     // DRR has no early-drop policy
    bool lastEvictedIP(uint32_t& ip) const override { ip = evictedIp_; return evicted_; }
    size_t trackingMemoryBytes() const override { return peakFlows_ * (sizeof(uint32_t) + sizeof(size_t)); }
};