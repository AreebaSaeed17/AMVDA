// Tests for LeakyBucket. Each one is small enough to verify by hand.
#include <cstdio>
#include "../leaky_bucket.h"

static int failures = 0;
#define CHECK(cond, msg) do { if (cond) std::printf("  PASS: %s\n", msg); \
                              else { std::printf("  FAIL: %s\n", msg); ++failures; } } while (0)

static Packet pkt(double t) { return Packet{t, 1, false}; }

int main() {
    std::printf("Test 1: burst of 10 at t=0, capacity 5\n");
    {
        LeakyBucket b(5, 1.0);
        int acc = 0, drop = 0;
        for (int i = 0; i < 10; ++i) (b.enqueue(pkt(0.0)) ? acc : drop)++;
        CHECK(acc == 5 && drop == 5, "5 accepted, 5 dropped");
    }

    std::printf("Test 2: leaking over time (rate 1/s)\n");
    {
        LeakyBucket b(5, 1.0);
        for (int i = 0; i < 5; ++i) b.enqueue(pkt(0.0));   // full: size 5
        b.enqueue(pkt(3.0));   // 3s later: 3 leaked (size 2), then new packet added -> 3
        CHECK(b.size() == 3, "after 3s queue is 2, plus new packet = 3");
    }

    std::printf("Test 3: idle time must not bank leak credit\n");
    {
        LeakyBucket b(5, 1.0);
        b.enqueue(pkt(0.0));
        int acc = 0;
        for (int i = 0; i < 10; ++i) acc += b.enqueue(pkt(100.0)) ? 1 : 0;
        CHECK(acc == 5, "burst after long idle still limited to capacity (5)");
    }

    std::printf("Test 4: fractional leak credit is kept\n");
    {
        LeakyBucket b(5, 1.0);
        b.enqueue(pkt(0.0));           // size 1
        b.enqueue(pkt(0.5));           // 0.5 credit, nothing leaks yet -> size 2
        CHECK(b.size() == 2, "0.5s at 1/s leaks nothing yet");
        b.enqueue(pkt(1.0));           // credit now 1.0 -> 1 leaks, then add -> size 2
        CHECK(b.size() == 2, "after 1.0s total, exactly 1 packet leaked");
    }

    std::printf(failures ? "\n%d TEST(S) FAILED\n" : "\nAll tests passed\n", failures);
    return failures;
}
