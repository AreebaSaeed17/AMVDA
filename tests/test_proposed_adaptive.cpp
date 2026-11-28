// Tests for step 3: the adaptive threshold.
#include <cstdio>
#include <cmath>
#include "../proposed.h"
#include "../baseline.h"
#include "../simulator.h"
#include "../traffic_gen.h"

static int failures = 0;
#define CHECK(cond, msg) do { if (cond) std::printf("  PASS: %s\n", msg); \
                              else { std::printf("  FAIL: %s\n", msg); ++failures; } } while (0)

// Send `n` packets from `ip` spread inside [t0, t0 + 1). Returns how many were dropped.
static int sendWindow(ProposedPolicer& pp, uint32_t ip, int n, double t0, bool attack = false) {
    int dropped = 0;
    for (int i = 0; i < n; ++i)
        if (!pp.admit(Packet{t0 + (double)i / n * 0.99 + (ip % 50) * 1e-6, ip, attack})) ++dropped;
    return dropped;
}

int main() {
    ProposedParams P;
    P.adaptive = true;
    P.capacity = 1000000;     // no tail drops: only the scoring policy can drop here
    P.avgRate = 0.3;          // fast average so the tests converge quickly

    std::printf("Test 1: a quiet start uses the floor\n");
    {
        ProposedPolicer pp(P);
        pp.admit(Packet{0.0, 1, false});
        CHECK(pp.currentThreshold() == P.minThreshold, "no history yet -> T = minThreshold");
    }

    std::printf("Test 2: T learns k * typical score (50 IPs x 10 pkts/window -> T near 30)\n");
    {
        ProposedPolicer pp(P);
        for (int w = 0; w < 40; ++w)
            for (uint32_t ip = 1; ip <= 50; ++ip) sendWindow(pp, ip, 10, w);
        pp.admit(Packet{40.0, 1, false});
        double T = pp.currentThreshold();
        std::printf("        (T = %.2f)\n", T);
        CHECK(std::fabs(T - 30.0) < 1.0, "T is about 3 x 10 = 30");
    }

    std::printf("Test 3: the same sender is judged differently in a quiet vs busy network\n");
    {
        // IP 9999 always sends 15 pkts/window. Others send 1/window (quiet) or 10/window (busy).
        int dropQuiet = 0, dropBusy = 0, sentQuiet = 0, sentBusy = 0;
        for (int mode = 0; mode < 2; ++mode) {
            int m = (mode == 0) ? 1 : 10;
            ProposedPolicer pp(P);
            for (int w = 0; w < 40; ++w) {
                for (uint32_t ip = 1; ip <= 50; ++ip) sendWindow(pp, ip, m, w);
                int d = sendWindow(pp, 9999, 15, w);
                if (w >= 20) { (mode == 0 ? dropQuiet : dropBusy) += d; (mode == 0 ? sentQuiet : sentBusy) += 15; }
            }
        }
        double q = 100.0 * dropQuiet / sentQuiet, b = 100.0 * dropBusy / sentBusy;
        std::printf("        (15 pkts/window: dropped %.0f%% when others send 1, %.0f%% when others send 10)\n", q, b);
        CHECK(q > 70.0, "quiet network: 15/window is far above normal -> mostly dropped");
        CHECK(b < 1.0, "busy network: 15/window is normal -> not dropped");
    }

    std::printf("Test 4: an attacker cannot drag T upwards (cleanOnly)\n");
    {
        double Tclean = 0, Tall = 0;
        for (int mode = 0; mode < 2; ++mode) {
            ProposedParams Q = P;
            Q.avgRate = 0.3;
            Q.cleanOnly = (mode == 0);
            ProposedPolicer pp(Q);
            for (int w = 0; w < 20; ++w) {
                for (uint32_t ip = 1; ip <= 50; ++ip) sendWindow(pp, ip, 1, w);       // normal: 1/window each
                if (w >= 5) sendWindow(pp, 9999, 500, w, true);                       // attacker from window 5
            }
            pp.admit(Packet{20.0, 1, false});
            (mode == 0 ? Tclean : Tall) = pp.currentThreshold();
        }
        std::printf("        (T with cleanOnly = %.2f, T if attacker packets feed the average = %.2f)\n", Tclean, Tall);
        CHECK(Tclean < 5.0, "cleanOnly: T stays small during the attack");
        CHECK(Tall > 10.0 * Tclean, "without cleanOnly the attacker pulls T far up (feedback loop)");
    }

    std::printf("Test 5: scenarios (average of 5 seeds)\n");
    {
        const char* names[] = {"none", "single", "botnet"};
        double lo[3] = {97.0, 95.0, 68.0};   // botnet: baseline is ~60%, so 68% is a clear improvement
        for (int s = 0; s < 3; ++s) {
            double base = 0, prop = 0;
            for (int seed = 1; seed <= 5; ++seed) {
                std::mt19937 rng(seed); ScenarioParams sp;
                PacketList pk = buildScenario(names[s], rng, sp);
                BaselinePolicer bp(50, 200.0);
                ProposedParams Q; Q.adaptive = true;
                ProposedPolicer pp(Q);
                base += runSimulation(bp, pk).legitThroughput();
                prop += runSimulation(pp, pk).legitThroughput();
            }
            base /= 5; prop /= 5;
            std::printf("        %-7s baseline %.1f%%  proposed %.1f%%\n", names[s], base, prop);
            char msg[100];
            std::snprintf(msg, sizeof msg, "%s: proposed legit throughput >= %.0f%%", names[s], lo[s]);
            CHECK(prop >= lo[s], msg);
        }
    }

    std::printf(failures ? "\n%d TEST(S) FAILED\n" : "\nAll tests passed\n", failures);
    return failures;
}
