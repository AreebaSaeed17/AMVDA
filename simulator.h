//This simulation loop feeds packets to a policer in chronological order
// and records whether each packet is accepted or dropped producing final performance metrics
#pragma once
#include <vector>
#include <algorithm>
#include "policer.h"
#include "metrics.h"


// this function determines which pkt came first
bool compareByTime(const Packet& firstPacket,
                   const Packet& secondPacket) 
{
    return firstPacket.time < secondPacket.time;
}

// this takes the policing mechanism and the pkt as input arg
// this is the core func of this header.
// it will sort the pkts, get the course of action for each pkt from admit func
// feed that data to the metric object so that it can update its stats and generate performance reports
inline Metrics runSimulation(Policer& policer, std::vector<Packet> packets) {
    
    // use the comparebytime func to sort pkts in arrival order
    std::sort(packets.begin(), packets.end(), compareByTime);

    Metrics m;      // obj

    // loop through the "sorted" pkts    
    // for each pkt, the policer will decide whether to admit it or not
    for (const Packet& p : packets) {
        bool accepted = policer.admit(p);
        m.record(p, accepted);
    }
    
    // returns the metric obj with updated records
    return m;
}

