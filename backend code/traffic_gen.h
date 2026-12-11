// Builds synthetic packet streams. Each function makes ONE kind of traffic.

// The generator creates the correct number of packets based on the desired rate
// places them at random times within the chosen time window
// and lets the simulator sort them into chronological order later

// How packets are made?
    // for a rate of R packets/s over a window [start, end],
    // we create R*(end-start) packets 

#pragma once
#include <vector>
#include <random>
#include <string>
#include <stdexcept>
#include "packet.h"

typedef std::vector<Packet> PacketList;

// IP ranges to tell traffic types apart 
const uint32_t LEGIT_IP_BASE   = 1;        // legit users:   1 .. 500
const uint32_t SINGLE_ATTACKER = 9999;     // one attacker:  9999
const uint32_t BOTNET_IP_BASE  = 10000;    // botnet:        10000 ..
const uint32_t CROWD_IP_BASE   = 50000;    // flash crowd:   50000 ..
const uint32_t SPOOF_IP_BASE   = 1000000;  // spoofed:       1000000 ..
const uint32_t NAT_IP          = 7777;     // one shared IP behind a NAT
const uint32_t LEGIT_USERS = 3000;  


// creates packets
    // for(each packet)
        // create random timestamp
        // create random source IP
        // mark as attack or legitimate
inline PacketList makeTraffic(std::mt19937& rng, double start, double end,
                              double ratePps, uint32_t ipBase, uint32_t numIPs,
                              bool isAttack) {
    PacketList out;
    long count = static_cast<long>(ratePps * (end - start));
    std::uniform_real_distribution<double> timeDist(start, end);
    std::uniform_int_distribution<uint32_t> ipDist(0, numIPs - 1);
    out.reserve(count);

    for (long i = 0; i < count; ++i)
        out.push_back(Packet{timeDist(rng), ipBase + ipDist(rng), isAttack});
    return out;
}

// All of the following functions deal with different types of incoming traffic and categorize them

// Normal background traffic for the whole run: 500 users.
inline PacketList genLegit(std::mt19937& rng, double duration, double ratePps) {
    return makeTraffic(rng, 0.0, duration, ratePps, LEGIT_IP_BASE, LEGIT_USERS, false);
}

// Scenario 1: ONE IP sends a huge number of packets.
inline PacketList genSingleAttacker(std::mt19937& rng, double s, double e, double rate) {
    return makeTraffic(rng, s, e, rate, SINGLE_ATTACKER, 1, true);
}

// Scenario 2: botnet
        // same total rate, spread over many IPs, so each IP looks small.
inline PacketList genBotnet(std::mt19937& rng, double s, double e, double rate, uint32_t bots) {
    return makeTraffic(rng, s, e, rate, BOTNET_IP_BASE, bots, true);
}

// Scenario 3: spoofed IPs
        //nearly every packet claims a different source.
inline PacketList genSpoofed(std::mt19937& rng, double s, double e, double rate) {
    return makeTraffic(rng, s, e, rate, SPOOF_IP_BASE, 1000000, true);
}

// Scenario 4: pulsing
        // attacker is on for 1s, then silent for 4s, repeating.
inline PacketList genPulsing(std::mt19937& rng, double s, double e, double rate) {
    PacketList out;
    for (double t = s; t < e; t += 5.0) {
        PacketList burst = makeTraffic(rng, t, std::min(t + 1.0, e), rate, SINGLE_ATTACKER, 1, true);
        out.insert(out.end(), burst.begin(), burst.end());
    }
    return out;
}

// Scenario 5: FLASH CROWD 
        // a sudden surge of REAL users (isAttack = false!)
        // A good defence must not punish these
inline PacketList genFlashCrowd(std::mt19937& rng, double s, double e, double rate, uint32_t users) {
    return makeTraffic(rng, s, e, rate, CROWD_IP_BASE, users, false);
}

// Scenario 6: NAT
// One shared public IP carries legitimate traffic from 50 distinct user sessions.
inline PacketList genNat(std::mt19937& rng, double s, double e, double rate) {
    PacketList out;
    long count = static_cast<long>(rate * (e - s));
    std::uniform_real_distribution<double> timeDist(s, e);
    std::uniform_int_distribution<uint16_t> portDist(1024, 1073); // 50 simulated NAT users
    out.reserve(count);

    for (long i = 0; i < count; ++i) {
        Packet pkt;
        pkt.time     = timeDist(rng);
        pkt.srcIP    = NAT_IP;
        pkt.isAttack = false;
        pkt.dstPort  = portDist(rng);
        out.push_back(pkt);
    }
    return out;
}

// ---- Scenario builder ---
struct ScenarioParams {
    double duration   = 20.0;   // total simulated seconds
    double legitRate  = 100.0;  // background packets/s
    double eventStart = 5.0;    // when the attack / crowd begins
    double eventEnd   = 15.0;   // when it ends (so we can watch recovery)
    double attackRate = 1000.0; // packets/s during the event
    uint32_t bots     = 1000;    // botnet size
};

// this combines legitimate traffic with one chosen attack scenario before the simulation runs
// all = background traffic
// extra = whatever event is happening

inline PacketList buildScenario(const std::string& name, std::mt19937& rng, const ScenarioParams& p) {

    PacketList all = genLegit(rng, p.duration, p.legitRate);
    PacketList extra;

    // based on type of traffic, append it to extra
    if (name == "none")           { /* background traffic only */ }
    else if (name == "single")    extra = genSingleAttacker(rng, p.eventStart, p.eventEnd, p.attackRate);
    else if (name == "botnet")    extra = genBotnet(rng, p.eventStart, p.eventEnd, p.attackRate, p.bots);
    else if (name == "spoofed")   extra = genSpoofed(rng, p.eventStart, p.eventEnd, p.attackRate);
    else if (name == "pulsing")   extra = genPulsing(rng, p.eventStart, p.eventEnd, p.attackRate);
    else if (name == "flash")     extra = genFlashCrowd(rng, p.eventStart, p.eventEnd, p.attackRate, 2000);
    else if (name == "nat")       extra = genNat(rng, p.eventStart, p.eventEnd, p.attackRate / 5.0);
    else throw std::runtime_error("unknown scenario: " + name);

    // append extra to all
    all.insert(all.end(), extra.begin(), extra.end());
    return all;   
}


/* eg in a botnet scenario
   
    all = 
    [
    2000 pkts]

    extra =
    [
    10000 botnet packets
    ]

        AFTER insert()

        all =
        [
        2000 legitimate packets,
        10000 botnet packets
        ]
        
  */