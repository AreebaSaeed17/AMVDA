#pragma once
#include <cstdint>
struct Packet {
    double   time;      // arrival time in simulated seconds
    uint32_t srcIP;     // source IP stored as a 32-bit number
    bool     isAttack;  // ground-truth label 
                        // (the firewall can NOT look at this. 
                        // only the metrics use it to check if we dropped the right packets)
    uint16_t dstPort = 0;   // destination port (0 if unspecified)
};
