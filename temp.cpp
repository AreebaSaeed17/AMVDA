// count_min_sketch.h
// A Count-Min Sketch: estimates "how many times have I seen item X?" using a
// FIXED amount of memory, no matter how many different items show up.
//
// Picture a grid with `depth` rows and `width` columns, all starting at 0.
// Each row has its own hash function that maps an IP to one column.
//   add(ip):      in EVERY row, add to the cell that row's hash picks
//   estimate(ip): look at those same cells and return the SMALLEST one
//
// Why the minimum? Different IPs can land in the same cell (a "collision"), which
// only ever makes a cell too BIG, never too small. So every cell is >= the true
// count, and the smallest cell is the one with the least collision noise.
// => the estimate can overcount, but it can NEVER undercount.
#pragma once
#include <vector>
#include <cstdint>
#include <random>
#include <algorithm>
#include <cstddef>

class CountMinSketch {
public:
    // Two sketches built with the SAME seed use the SAME hash functions.
    // (We will need that later: one sketch holds counts, another holds scores.)
    CountMinSketch(size_t depth, size_t width, unsigned seed)
        : depth_(depth), width_(width), cells_(depth * width, 0.0), a_(depth), b_(depth) {
        std::mt19937_64 rng(seed);
        std::uniform_int_distribution<uint64_t> aDist(1, PRIME - 1);   // a must not be 0
        std::uniform_int_distribution<uint64_t> bDist(0, PRIME - 1);
        for (size_t r = 0; r < depth_; ++r) {
            a_[r] = aDist(rng);
            b_[r] = bDist(rng);
        }
    }

    // Count `amount` more occurrences of this IP.
    void add(uint32_t ip, double amount = 1.0) {
        for (size_t r = 0; r < depth_; ++r)
            cells_[index(r, ip)] += amount;
    }

    // Estimated count for this IP: the minimum over its cells in every row.
    double estimate(uint32_t ip) const {
        double best = cells_[index(0, ip)];
        for (size_t r = 1; r < depth_; ++r)
            best = std::min(best, cells_[index(r, ip)]);
        return best;
    }

    // Set every cell back to 0.
    void clear() { std::fill(cells_.begin(), cells_.end(), 0.0); }

    // Memory used, in cells. Depends ONLY on depth x width, never on how many IPs we saw.
    size_t memoryCells() const { return depth_ * width_; }

    // Direct access to all cells (the EWMA step will use this to blend two sketches).
    std::vector<double>&       cells()       { return cells_; }
    const std::vector<double>& cells() const { return cells_; }

private:
    static const uint64_t PRIME = 2147483647ULL;   // 2^31 - 1, a prime number

    // Which cell (in a flat array) does `ip` map to in row `r`?
    //   hash = ((a * ip + b) mod PRIME) mod width     <- a standard "universal hash"
    size_t index(size_t r, uint32_t ip) const {
        uint64_t h = (a_[r] * ip + b_[r]) % PRIME;
        return r * width_ + (h % width_);
    }

    size_t depth_, width_;
    std::vector<double> cells_;       // depth x width grid stored as one flat array
    std::vector<uint64_t> a_, b_;     // each row's hash parameters
};
