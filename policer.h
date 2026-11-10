// adding needed libraries
// adding prior header files to the next headers
#pragma once
#include <string>
#include "packet.h"

// a policer is going to determine whether or not we let a pkt through
// Every algorithm (baseline, RED, CHOKe, DRR, proposed) added later will inherit from this
// so the simulator can run any of them with the same code

class Policer {
public:
    virtual ~Policer() {
    }
    virtual bool admit(const Packet& p) = 0;     // true = accepted, false = dropped
    virtual std::string name() const = 0;
};