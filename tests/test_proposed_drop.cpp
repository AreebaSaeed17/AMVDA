// Tests for step 2: the graduated drop with a fixed threshold.
#include <cstdio>
#include <cmath>
#include "../proposed.h"
#include "../baseline.h"
#include "../simulator.h"
#include "../traffic_gen.h"

static int failures = 0;
#define CHECK(cond, msg) do { if (cond) std::printf("  PASS: %s\n", msg); \
                              else { std::printf("  FAIL: %s\n", msg); ++failures; } } while (0)
static bool near(double a, double b) { return std::fabs(a - b) < 1e-9; }

int main() {
    ProposedParams P;
    P.threshold = 20.0;          // T = 20, so 2T = 40, max drop = 0.9
    P.capacity = 100000;         // huge bucket: only the scoring policy can drop packets

    std::printf("Test 1: the drop curve (hand-checkable)\n");
    {
        ProposedPolicer pp(P);
        CHECK(near(pp.dropProbability(0.0), 0.0),   "score 0   -> 0");
        CHECK(near(pp.dropProbability(20.0), 0.0),  "score T   -> 0");
        CHECK(near(pp.dropProbability(25.0), 0.225), "score 25  -> 0.9 * 5/20 = 0.225");
        CHECK(near(pp.dropProbability(30.0), 0.45), "score 1.5T -> 0.45 (halfway)");
        CHECK(near(pp.dropProbability(40.0), 0.9),  "score 2T  -> 0.9");
        CHECK(near(pp.dropProbability(1000.0), 0.9), "score far above 2T -> capped at 0.9");
    }

    std::printf("Test 2: heavy IP is dropped ~90%%, light IP never\n");
    {
        ProposedPolicer pp(P);
        long attArr = 0, attDrop = 0, usrArr = 0, usrDrop = 0;
        for (int w = 0; w < 20; ++w) {
            for (int i = 0; i < 500; ++i) {          // attacker: 500 pkts/window
                bool ok = pp.admit(Packet{w + i / 500.0 * 0.99, 9999, true});
                if (w >= 10) { ++attArr; if (!ok) ++attDrop; }   // measure after warm-up
            }
            for (int i = 0; i < 3; ++i) {            // normal user: 3 pkts/window
                bool ok = pp.admit(Packet{w + i / 3.0 * 0.99 + 0.001, 7, false});
                if (w >= 10) { ++usrArr; if (!ok) ++usrDrop; }
            }
        }
        double attRate = 100.0 * attDrop / attArr;
        std::printf("        (attacker dropped %.1f%%, normal user dropped %ld of %ld)\n", attRate, usrDrop, usrArr);
        CHECK(attRate > 85.0 && attRate < 95.0, "attacker dropped about 90%");
        CHECK(usrDrop == 0, "normal user never dropped");
    }

    std::printf("Test 3: forgiveness - drops stop after the attack ends\n");
    {
        ProposedPolicer pp(P);
        for (int w = 0; w < 10; ++w)
            for (int i = 0; i < 500; ++i) pp.admit(Packet{w + i / 500.0 * 0.99, 9999, true});
        pp.admit(Packet{10.0, 1, false});
        double scoreAtEnd = pp.scoreOf(9999);
        // attacker goes silent; a bystander keeps the clock moving for 15 more windows
        for (int w = 11; w < 25; ++w) pp.admit(Packet{(double)w, 1, false});
        double scoreLater = pp.scoreOf(9999);
        std::printf("        (score at end of attack %.0f, 14 quiet windows later %.1f)\n", scoreAtEnd, scoreLater);
        CHECK(scoreLater <= P.threshold, "score decayed below T");
        CHECK(near(pp.dropProbability(scoreLater), 0.0), "so the attacker is no longer dropped");
    }

    std::printf("Test 4: same seed -> same results\n");
    {
        std::mt19937 r1(5), r2(5);
        ScenarioParams sp;
        PacketList a = buildScenario("single", r1, sp), b = buildScenario("single", r2, sp);
        ProposedPolicer p1(P), p2(P);
        Metrics m1 = runSimulation(p1, a), m2 = runSimulation(p2, b);
        CHECK(m1.legitAccepted == m2.legitAccepted && p1.policyDrops() == p2.policyDrops(), "two identical runs match exactly");
    }

    std::printf("Test 5: single attacker scenario - baseline vs proposed\n");
    {
        std::mt19937 rng(42);
        ScenarioParams sp;
        PacketList pk = buildScenario("single", rng, sp);
        BaselinePolicer bp(50, 200.0);
        ProposedParams Q; Q.capacity = 50; Q.leakRate = 200.0; Q.threshold = 20.0;
        ProposedPolicer pp(Q);
        Metrics mb = runSimulation(bp, pk), mp = runSimulation(pp, pk);
        mb.print("        Baseline:"); mp.print("        Proposed:");
        CHECK(mp.legitThroughput() > mb.legitThroughput() + 15.0, "proposed keeps clearly more legit traffic");
    }

    std::printf(failures ? "\n%d TEST(S) FAILED\n" : "\nAll tests passed\n", failures);
    return failures;
}
