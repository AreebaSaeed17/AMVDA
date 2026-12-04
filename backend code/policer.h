// adding needed libraries
// adding prior header files to the next headers
#pragma once
#include <string>
#include <cstddef>
#include "packet.h"

// a policer is going to determine whether or not we let a pkt through
// Every algorithm (baseline, RED, CHOKe, DRR, proposed) added later will inherit from this
// so the simulator can run any of them with the same code

// all funcs are virtual so that each inheriting algo implements its own version of policing
class Policer {
public:
   
    // this function actually determines whether the pkt can be let through or dropped
    // it takes a pkt as an input arg and based on each algo's implementation decides its action
    virtual bool admit(const Packet& p) = 0;     // true = accepted, false = dropped

    // return the name of algo being implemented as a string output
    virtual std::string name() const = 0;
    virtual bool lastDropWasPolicy() const { return false; }
    // If the last admit() threw out a packet that was ALREADY in the queue, return true and give its source IP.
    virtual bool lastEvictedIP(uint32_t& ip) const { (void)ip; return false; }
    virtual size_t trackingMemoryBytes() const { return 0; }

    virtual ~Policer() {} // destructor
};