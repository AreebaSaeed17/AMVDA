// used by RED and CHOKE
#pragma once
#include <deque>
#include <cstddef>
#include <cstdint>

// A finite FIFO of source IPs that drains at a constant rate (same leak logic as the leaky bucket).
struct IpQueue {
    size_t capacity;
    double rate;
    std::deque<uint32_t> q;
    double credit = 0.0, last = 0.0;
    bool init = false;

    IpQueue(size_t c, double r) : capacity(c), rate(r) {}

    void leak(double now) {                    // release packets for the time that has passed
        if (!init) { last = now; init = true; }
        credit += (now - last) * rate;
        last = now;
        while (credit >= 1.0 && !q.empty()) { q.pop_front(); credit -= 1.0; }
        if (q.empty()) credit = 0.0;           // an empty queue does not bank credit
    }
    bool enqueue(uint32_t ip) {                // tail drop when full
        if (q.size() >= capacity) return false;
        q.push_back(ip);
        return true;
    }
    size_t size() const { return q.size(); }
};