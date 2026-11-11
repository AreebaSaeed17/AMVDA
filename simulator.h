//This simulation loop feeds packets to a policer in chronological order
// and records whether each packet is accepted or dropped
// producing final performance metrics
#pragma once
#include <vector>
#include <algorithm>
#include "policer.h"
#include "metrics.h"

// sort the pkts in a chronological order
// if a pkt has arrived before another pkt, they should be arranged 

// this function determines which pkt came first
bool compareByTime(const Packet& firstPacket,
                   const Packet& secondPacket) 
{
    return firstPacket.time < secondPacket.time;
}

