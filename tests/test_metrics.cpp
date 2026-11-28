// Tests for the full metrics layer. Every expected value can be worked out by hand.
#include <cstdio>
#include <cmath>
#include <fstream>
#include <string>
#include "../proposed.h"
#include "../baseline.h"
#include "../simulator.h"
#include "../traffic_gen.h"

static int failures = 0;
#define CHECK(cond, msg) do { if (cond) std::printf("  PASS: %s\n", msg); \
                              else { std::printf("  FAIL: %s\n", msg); ++failures; } } while (0)
static bool near(double a, double b) { return std::fabs(a - b) < 1e-9; }

static Packet legit(double t, uint32_t ip)  { return Packet{t, ip, false}; }
static Packet attack(double t, uint32_t ip) { return Packet{t, ip, true}; }

static int countLines(const std::string& path) {
    std::ifstream f(path); std::string s; int n = 0;
    while (std::getline(f, s)) ++n;
    return n;
}

// A mock policer: drops every attack packet EARLY (policy drop) and accepts everything else.
struct EarlyDropper : Policer {
    bool last = false;
    bool admit(const Packet& p) override { last = p.isAttack; return !p.isAttack; }
    std::string name() const override { return "EarlyDropper"; }
    bool lastDropWasPolicy() const override { return last; }
    size_t trackingMemoryBytes() const override { return 123; }
};
// A mock policer: drops every attack packet only because "the queue is full" (not a policy drop).
struct QueueDropper : Policer {
    bool admit(const Packet& p) override { return !p.isAttack; }
    std::string name() const override { return "QueueDropper"; }
};

int main() {
    std::printf("Test 1: Jain's fairness index\n");
    {
        Metrics eq;                                   // two legit IPs, both fully served
        eq.record(legit(0, 1), true); eq.record(legit(0, 2), true);
        CHECK(near(eq.jainFairness(), 1.0), "equal treatment -> 1.0");

        Metrics un;                                   // IP 1 fully served (x=1), IP 2 never (x=0)
        un.record(legit(0, 1), true); un.record(legit(0, 2), false);
        CHECK(near(un.jainFairness(), 0.5), "one served, one starved -> (1)^2 / (2*1) = 0.5");

        Metrics half;                                 // x = 1.0 and x = 0.5
        half.record(legit(0, 1), true);
        half.record(legit(0, 2), true); half.record(legit(0, 2), false);
        CHECK(near(half.jainFairness(), 1.5 * 1.5 / (2 * 1.25)), "x = 1 and 0.5 -> 2.25 / 2.5 = 0.9");
    }

    std::printf("Test 2: mitigation latency\n");
    {
        Metrics m;
        // attack starts at t=10 (first attack packet). IP 5 is early-dropped at t=12, IP 6 at t=14, IP 7 never.
        m.record(attack(10, 5), true);
        m.record(attack(11, 6), true);
        m.record(attack(11.5, 7), true);
        m.record(attack(12, 5), false, true);
        m.record(attack(14, 6), false, true);
        m.record(attack(15, 5), false, true);          // a LATER drop must not change IP 5's first-drop time
        CHECK(near(m.mitigationFirst(), 2.0), "first reaction: 12 - 10 = 2 s");
        CHECK(near(m.mitigationMean(), 3.0), "mean over caught IPs: (2 + 4) / 2 = 3 s");
        CHECK(near(m.attackersCaughtPct(), 100.0 * 2 / 3), "2 of 3 attacker IPs were caught");

        Metrics none;
        none.record(attack(1, 9), false, false);        // dropped, but only because the queue was full
        CHECK(none.mitigationFirst() < 0, "queue drops are not early drops -> latency n/a (-1)");
    }

    std::printf("Test 3: per-second time series\n");
    {
        Metrics m;
        m.record(legit(0.2, 1), true);                  // second 0
        m.record(legit(0.7, 2), false);                 // second 0
        m.record(attack(1.3, 9), true);                 // second 1  (0.2 is the start, so 1.3 - 0.2 = 1.1)
        CHECK(m.series.size() == 2, "two seconds recorded");
        CHECK(m.series[0].legitArrived == 2 && m.series[0].legitAccepted == 1, "second 0: 2 legit arrived, 1 accepted");
        CHECK(m.series[1].attackArrived == 1 && m.series[1].attackAccepted == 1, "second 1: 1 attack arrived, accepted");
    }

    std::printf("Test 4: simulator fills in the extra metrics\n");
    {
        std::vector<Packet> pk = {legit(0, 1), attack(1, 9), attack(2, 9), legit(3, 2)};
        EarlyDropper ed; QueueDropper qd;
        Metrics me = runSimulation(ed, pk), mq = runSimulation(qd, pk);
        CHECK(me.trackingBytes == 123 && me.policerName == "EarlyDropper", "memory and name come from the policer");
        CHECK(near(me.mitigationFirst(), 0.0), "early drops: first attack packet dropped at once -> latency 0");
        CHECK(mq.mitigationFirst() < 0, "queue-only drops: latency n/a");
        CHECK(me.packetsProcessed == 4, "4 packets processed");
    }

    std::printf("Test 5: the proposed policer reports memory and early drops\n");
    {
        ProposedParams P;                               // 4 rows x 4096 columns, two sketches, 8 bytes each
        ProposedPolicer pp(P);
        CHECK(pp.trackingMemoryBytes() == 2u * 4 * 4096 * 8, "2 sketches x 4 x 4096 x 8 bytes = 262144");
        BaselinePolicer bp(50, 200.0);
        CHECK(bp.trackingMemoryBytes() == 0 && !bp.lastDropWasPolicy(), "baseline: no tracking memory, never early-drops");
    }

    std::printf("Test 6: processing time is measured\n");
    {
        std::mt19937 rng(1); ScenarioParams sp;
        PacketList pk = buildScenario("single", rng, sp);
        ProposedParams P; P.adaptive = true;
        ProposedPolicer pp(P);
        Metrics m = runSimulation(pp, pk);
        CHECK(m.nsPerPacket > 0.0, "ns per packet is positive");
        std::printf("        (%.0f ns/packet)\n", m.nsPerPacket);
        CHECK(m.mitigationFirst() >= 0.0, "the proposed policer early-drops the single attacker");
        std::printf("        (first reaction %.2f s after the attack began)\n", m.mitigationFirst());
    }

    std::printf("Test 7: CSV files\n");
    {
        Metrics m;
        m.record(legit(0, 1), true); m.record(legit(1.5, 1), true);
        const char* sum = "test_tmp_summary.csv";
        FILE* f = std::fopen(sum, "w");
        Metrics::writeSummaryHeader(f);
        m.writeSummaryRow(f, "x", "baseline", 42);
        std::fclose(f);
        CHECK(countLines(sum) == 2, "summary file: header + 1 row");
        CHECK(m.writeTimeSeries("test_tmp_ts.csv") && countLines("test_tmp_ts.csv") == 3, "time series: header + 2 seconds");

        std::vector<Packet> pk = {legit(0, 1), legit(1, 2), attack(2, 9)};
        BaselinePolicer bp(50, 200.0);
        FILE* log = std::fopen("test_tmp_log.csv", "w");
        runSimulation(bp, pk, log);
        std::fclose(log);
        CHECK(countLines("test_tmp_log.csv") == 4, "packet log: header + 3 packets");
        std::remove(sum); std::remove("test_tmp_ts.csv"); std::remove("test_tmp_log.csv");
    }

    std::printf(failures ? "\n%d TEST(S) FAILED\n" : "\nAll tests passed\n", failures);
    return failures;
}
