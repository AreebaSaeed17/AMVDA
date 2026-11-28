// Tests for the traffic generator.
#include <cstdio>
#include <cmath>
#include <set>
#include "../traffic_gen.h"

static int failures = 0;
#define CHECK(cond, msg) do { if (cond) std::printf("  PASS: %s\n", msg); \
                              else { std::printf("  FAIL: %s\n", msg); ++failures; } } while (0)

int main() {
    std::mt19937 rng(1);

    std::printf("Test 1: single attacker\n");
    {
        PacketList p = genSingleAttacker(rng, 5.0, 15.0, 1000.0);
        bool allSame = true, allAttack = true, inWindow = true;
        for (auto& x : p) {
            if (x.srcIP != SINGLE_ATTACKER) allSame = false;
            if (!x.isAttack) allAttack = false;
            if (x.time < 5.0 || x.time > 15.0) inWindow = false;
        }
        CHECK(p.size() == 10000, "1000 pkt/s x 10 s = 10000 packets");
        CHECK(allSame, "all packets from the one attacker IP");
        CHECK(allAttack, "all labelled attack");
        CHECK(inWindow, "all times inside [5, 15]");
    }

    std::printf("Test 2: botnet spreads over many IPs\n");
    {
        PacketList p = genBotnet(rng, 5.0, 15.0, 1000.0, 500);
        std::set<uint32_t> ips;
        for (auto& x : p) ips.insert(x.srcIP);
        CHECK(p.size() == 10000, "same total volume as single attacker");
        CHECK(ips.size() > 490 && ips.size() <= 500, "about 500 distinct bot IPs");
    }

    std::printf("Test 3: spoofed IPs are almost all unique\n");
    {
        PacketList p = genSpoofed(rng, 0.0, 10.0, 1000.0);
        std::set<uint32_t> ips;
        for (auto& x : p) ips.insert(x.srcIP);
        CHECK(ips.size() > 9900, "nearly every packet has a different source IP");
    }

    std::printf("Test 4: flash crowd is legitimate\n");
    {
        PacketList p = genFlashCrowd(rng, 5.0, 15.0, 1000.0, 2000);
        bool anyAttack = false;
        for (auto& x : p) if (x.isAttack) anyAttack = true;
        CHECK(!anyAttack, "no flash-crowd packet is labelled attack");
    }

    std::printf("Test 5: pulsing is on 1s out of every 5s\n");
    {
        PacketList p = genPulsing(rng, 5.0, 15.0, 1000.0);
        CHECK(p.size() == 2000, "2 bursts x 1 s x 1000 pkt/s = 2000 packets");
    }

    std::printf("Test 6: buildScenario\n");
    {
        ScenarioParams sp;
        PacketList p = buildScenario("single", rng, sp);
        CHECK(p.size() == 2000 + 10000, "legit (100 x 20) + attack (1000 x 10)");
        bool threw = false;
        try { buildScenario("bogus", rng, sp); } catch (const std::exception&) { threw = true; }
        CHECK(threw, "unknown scenario name throws an error");
    }

    std::printf(failures ? "\n%d TEST(S) FAILED\n" : "\nAll tests passed\n", failures);
    return failures;
}
