// Tests for step 1 of the proposed policer: windows and EWMA scores.
#include <cstdio>
#include <cmath>
#include <random>
#include "../proposed.h"
#include "../baseline.h"

static int failures = 0;
#define CHECK(cond, msg) do { if (cond) std::printf("  PASS: %s\n", msg); \
                              else { std::printf("  FAIL: %s\n", msg); ++failures; } } while (0)
static bool near(double a, double b) { return std::fabs(a - b) < 1e-6; }

// Send `n` packets from `ip`, spread evenly inside [t0, t0 + 1).
static void sendWindow(ProposedPolicer& pp, uint32_t ip, int n, double t0) {
    for (int i = 0; i < n; ++i)
        pp.admit(Packet{t0 + (double)i / n * 0.99, ip, false});
}

int main() {
    ProposedParams P;            // alpha = 0.3, window = 1 s, wide sketch (almost no collisions)
    P.capacity = 100000;         // huge bucket so it never drops: we only test the scores here

    std::printf("Test 1: EWMA after one window (hand-check: 0.3*100 + 0.7*0 = 30)\n");
    {
        ProposedPolicer pp(P);
        sendWindow(pp, 42, 100, 0.0);
        CHECK(near(pp.scoreOf(42), 0.0), "score is still 0 while the window is open");
        pp.admit(Packet{1.0, 99, false});      // t=1.0 closes window 0
        CHECK(pp.windowsCompleted() == 1, "one window completed");
        CHECK(near(pp.scoreOf(42), 30.0), "score = 30");
    }

    std::printf("Test 2: score keeps climbing under a sustained flood\n");
    {
        ProposedPolicer pp(P);
        for (int w = 0; w < 3; ++w) sendWindow(pp, 42, 100, (double)w);
        pp.admit(Packet{3.0, 99, false});      // closes window 2
        // window1: 30 ; window2: 0.3*100+0.7*30 = 51 ; window3: 0.3*100+0.7*51 = 65.7
        CHECK(near(pp.scoreOf(42), 65.7), "30 -> 51 -> 65.7 after three windows");
    }

    std::printf("Test 3: score DECAYS when the IP goes quiet\n");
    {
        ProposedPolicer pp(P);
        sendWindow(pp, 42, 100, 0.0);
        pp.admit(Packet{1.0, 99, false});      // score(42) = 30
        pp.admit(Packet{2.0, 99, false});      // quiet window: 0.7 * 30 = 21
        CHECK(near(pp.scoreOf(42), 21.0), "30 -> 21 after one quiet window");
        pp.admit(Packet{3.0, 99, false});
        CHECK(near(pp.scoreOf(42), 14.7), "21 -> 14.7 after another");
    }

    std::printf("Test 4: a long idle gap closes many windows\n");
    {
        ProposedPolicer pp(P);
        sendWindow(pp, 42, 100, 0.0);
        pp.admit(Packet{6.5, 99, false});      // windows 0..5 all close
        CHECK(pp.windowsCompleted() == 6, "6 windows closed");
        // 30 * 0.7^5 = 5.0421
        CHECK(near(pp.scoreOf(42), 30.0 * std::pow(0.7, 5)), "score decayed 5 times: 30 * 0.7^5");
    }

    std::printf("Test 5: attacker vs normal user get very different scores\n");
    {
        ProposedPolicer pp(P);
        for (int w = 0; w < 5; ++w) {
            sendWindow(pp, 9999, 500, (double)w);   // attacker: 500 packets/window
            sendWindow(pp, 7, 3, (double)w);        // normal user: 3 packets/window
        }
        pp.admit(Packet{5.0, 99, false});
        double att = pp.scoreOf(9999), usr = pp.scoreOf(7);
        std::printf("        (attacker score %.1f, normal user score %.1f)\n", att, usr);
        CHECK(att > 100 * usr, "attacker's score is more than 100x the normal user's");
    }

    std::printf("Test 6: step 1 accepts/drops exactly like the baseline\n");
    {
        ProposedParams Q; Q.capacity = 20; Q.leakRate = 50.0;
        ProposedPolicer pp(Q);
        BaselinePolicer bp(20, 50.0);
        std::mt19937 rng(3);
        bool same = true;
        double t = 0;
        for (int i = 0; i < 5000; ++i) {
            t += (rng() % 100) / 5000.0;                       // time moves forward
            Packet p{t, (uint32_t)(1 + rng() % 30), false};
            if (pp.admit(p) != bp.admit(p)) same = false;
        }
        CHECK(same, "5000 random packets: identical decisions to BaselinePolicer");
    }

    std::printf(failures ? "\n%d TEST(S) FAILED\n" : "\nAll tests passed\n", failures);
    return failures;
}
