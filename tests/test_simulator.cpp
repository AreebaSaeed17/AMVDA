// Tests for metrics.h, baseline.h and simulator.h.
// We use tiny "mock" policers so the expected answers are obvious.
#include <cstdio>
#include <cmath>
#include <vector>
#include "../baseline.h"
#include "../simulator.h"

static int failures = 0;
#define CHECK(cond, msg) do { if (cond) std::printf("  PASS: %s\n", msg); \
                              else { std::printf("  FAIL: %s\n", msg); ++failures; } } while (0)
static bool near(double a, double b) { return std::fabs(a - b) < 1e-9; }

// ---- mock policers ----
struct AlwaysAccept : Policer {
    bool admit(const Packet&) override { return true; }
    std::string name() const override { return "AlwaysAccept"; }
};
struct AlwaysDrop : Policer {
    bool admit(const Packet&) override { return false; }
    std::string name() const override { return "AlwaysDrop"; }
};
struct Recorder : Policer {              // remembers the order packets arrive in
    std::vector<double> times;
    bool admit(const Packet& p) override { times.push_back(p.time); return true; }
    std::string name() const override { return "Recorder"; }
};

static Packet legit(double t)  { return Packet{t, 1, false}; }
static Packet attack(double t) { return Packet{t, 99, true}; }

int main() {
    std::printf("Test 1: Metrics arithmetic\n");
    {
        Metrics m;
        for (int i = 0; i < 3; ++i) m.record(legit(0), true);    // 3 legit accepted
        m.record(legit(0), false);                               // 1 legit dropped
        for (int i = 0; i < 4; ++i) m.record(attack(0), false);  // 4 attacks dropped
        m.record(attack(0), true);                               // 1 attack accepted
        CHECK(near(m.legitThroughput(), 75.0),   "legit throughput = 3/4 = 75%");
        CHECK(near(m.falsePositiveRate(), 25.0), "false positive = 1/4 = 25%");
        CHECK(near(m.attackDropRate(), 80.0),    "attack drop = 4/5 = 80%");
    }

    std::printf("Test 2: Metrics with no packets doesn't divide by zero\n");
    {
        Metrics m;
        CHECK(near(m.legitThroughput(), 0.0) && near(m.attackDropRate(), 0.0), "empty metrics are 0, not NaN");
    }

    std::printf("Test 3: Simulator with mock policers\n");
    {
        std::vector<Packet> pk = {legit(1), legit(2), attack(3), attack(4)};
        AlwaysAccept a; AlwaysDrop d;
        Metrics ma = runSimulation(a, pk), md = runSimulation(d, pk);
        CHECK(near(ma.legitThroughput(), 100.0) && near(ma.attackDropRate(), 0.0), "AlwaysAccept: 100% legit, 0% attack dropped");
        CHECK(near(md.legitThroughput(), 0.0) && near(md.attackDropRate(), 100.0),  "AlwaysDrop: 0% legit, 100% attack dropped");
    }

    std::printf("Test 4: Simulator sorts packets by time\n");
    {
        std::vector<Packet> pk = {legit(5.0), legit(1.0), legit(3.0), legit(2.0)};
        Recorder r;
        runSimulation(r, pk);
        bool sorted = r.times.size() == 4 && r.times[0] == 1.0 && r.times[1] == 2.0
                      && r.times[2] == 3.0 && r.times[3] == 5.0;
        CHECK(sorted, "policer saw packets as 1, 2, 3, 5");
    }

    std::printf("Test 5: Baseline end-to-end (capacity 5, leak 1/s)\n");
    {
        // 5 legit first, then 5 attack, all essentially at t=0
        std::vector<Packet> a;
        for (int i = 0; i < 5; ++i) a.push_back(legit(i * 0.0001));
        for (int i = 5; i < 10; ++i) a.push_back(attack(i * 0.0001));
        BaselinePolicer bp(5, 1.0);
        Metrics m = runSimulation(bp, a);
        CHECK(near(m.legitThroughput(), 100.0) && near(m.attackDropRate(), 100.0),
              "legit arrives first -> fills the bucket, all attack dropped");

        // Same packets, but the attack arrives first
        std::vector<Packet> b;
        for (int i = 0; i < 5; ++i) b.push_back(attack(i * 0.0001));
        for (int i = 5; i < 10; ++i) b.push_back(legit(i * 0.0001));
        BaselinePolicer bp2(5, 1.0);
        Metrics m2 = runSimulation(bp2, b);
        CHECK(near(m2.legitThroughput(), 0.0) && near(m2.attackDropRate(), 0.0),
              "attack arrives first -> fills the bucket, ALL legit dropped (the problem!)");
    }

    std::printf(failures ? "\n%d TEST(S) FAILED\n" : "\nAll tests passed\n", failures);
    return failures;
}
