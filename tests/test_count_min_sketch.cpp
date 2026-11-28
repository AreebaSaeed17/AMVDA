// Tests for the Count-Min Sketch.
#include <cstdio>
#include <cmath>
#include <random>
#include "../count_min_sketch.h"

static int failures = 0;
#define CHECK(cond, msg) do { if (cond) std::printf("  PASS: %s\n", msg); \
                              else { std::printf("  FAIL: %s\n", msg); ++failures; } } while (0)

int main() {
    std::printf("Test 1: width 1 means EVERYTHING collides (hand-checkable)\n");
    {
        CountMinSketch s(1, 1, 7);      // a single cell
        s.add(5); s.add(6); s.add(6);
        CHECK(s.estimate(5) == 3, "IP 5 was added once, but estimate is 3 (collisions overcount)");
        CHECK(s.estimate(123456) == 3, "an IP never seen also reads 3");
    }

    std::printf("Test 2: wide sketch, few items -> exact\n");
    {
        CountMinSketch s(4, 1000, 7);
        for (int i = 0; i < 7; ++i) s.add(42);
        s.add(43);
        CHECK(s.estimate(42) == 7, "IP 42 added 7 times reads 7");
        CHECK(s.estimate(43) == 1, "IP 43 added once reads 1");
        CHECK(s.estimate(99) == 0, "IP 99 never added reads 0");
    }

    std::printf("Test 3: NEVER undercounts, even with lots of noise\n");
    {
        CountMinSketch s(4, 1000, 7);
        std::mt19937 rng(1);
        for (int i = 0; i < 1000; ++i) s.add(777);           // heavy IP: 1000 packets
        for (int i = 0; i < 5000; ++i) s.add(100000 + rng() % 100000);   // 5000 other packets
        double est = s.estimate(777);
        CHECK(est >= 1000, "estimate >= true count (1000)");
        CHECK(est < 1100, "estimate stays close to the true count");
        std::printf("        (true = 1000, estimate = %.0f)\n", est);
    }

    std::printf("Test 4: more rows can only help\n");
    {
        // Same seed -> row 0 is identical in both sketches, so d=4 can't be worse than d=1.
        CountMinSketch one(1, 200, 5), four(4, 200, 5);
        std::mt19937 rng(2);
        for (int i = 0; i < 300; ++i) { one.add(9); four.add(9); }
        for (int i = 0; i < 5000; ++i) { uint32_t ip = 1000 + rng() % 5000; one.add(ip); four.add(ip); }
        CHECK(four.estimate(9) <= one.estimate(9), "4 rows give an estimate <= 1 row");
        std::printf("        (true = 300, 1 row = %.0f, 4 rows = %.0f)\n", one.estimate(9), four.estimate(9));
    }

    std::printf("Test 5: clear() and fixed memory\n");
    {
        CountMinSketch s(4, 1000, 7);
        size_t before = s.memoryCells();
        for (uint32_t ip = 0; ip < 100000; ++ip) s.add(ip);     // 100,000 different IPs
        CHECK(s.memoryCells() == before && before == 4000, "memory is 4 x 1000 cells regardless of IPs seen");
        s.clear();
        CHECK(s.estimate(5) == 0, "after clear(), estimates are 0 again");
    }

    std::printf("Test 6: same seed -> same hashes\n");
    {
        CountMinSketch a(4, 1000, 11), b(4, 1000, 11);
        a.add(55, 3.0); b.add(55, 3.0);
        CHECK(a.cells() == b.cells(), "two sketches with the same seed fill the same cells");
    }

    std::printf(failures ? "\n%d TEST(S) FAILED\n" : "\nAll tests passed\n", failures);
    return failures;
}
