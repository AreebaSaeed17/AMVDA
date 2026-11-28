/*
this is the implementation of core data structure

A Count-Min Sketch (CMS) is a probabilistic data structure that:
    Keeps approximate packet counts using fixed memory.
    Instead of remembering every IP separately, it stores only a small table of counters
    it will determine how many times it has seen smth using fixed amount of memory no matter how many items 
*/

// NOTE:
    // this stores count per cell not count per ip
    // if multiple ips get mapped or hashed to the same cell, thats collision and it fake increases the count
    // hence the more rows and columns there are, the better
#pragma once
#include <vector>
#include <cstdint>
#include <random>
#include <algorithm>
#include <cstddef>


// a grid with `depth` = rows and `width` =columns, all starting at 0.
    // Each row has its own hash function that maps an IP to one column
    // hash function is a rule that tells us where to store information in the table.
class CountMinSketch { 
    private:
    static const uint64_t PRIME = 2147483647ULL;   

    // h is the hash formula
        // It converts an IP address into a pseudo-random number.
    size_t index(size_t r, uint32_t ip) const {
        uint64_t h = (a_[r] * ip + b_[r]) % PRIME;
        return r * width_ + (h % width_);       // %width{col} forces that num to the correct column
    }

    size_t depth_, width_;
    std::vector<double> cells_;       // each entry space
    std::vector<uint64_t> a_, b_;     // each row's hash parameters
                                      // different parameters for each row so different function for each row

    public:
    // Two sketches that are built with the SAME seed use the SAME hash functions
        // the seed passed as an arg will actually be responsible for the hash function of that row
    // (We will use that later: one sketch holds counts, another holds scores)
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

    /*
        Every row has its own hash function (because it has different a and b values). 
        For an incoming IP, each row independently computes a column and increments that cell. 
        The same IP always maps to the same cell within a given row
        and using multiple rows helps reduce the effect of collisions when estimating counts later.   
        so the add() function will increment all the rows everytime an ip comes 
    */
    void add(uint32_t ip, double amount = 1.0) {
        for (size_t r = 0; r < depth_; ++r)
            cells_[index(r, ip)] += amount;
    }

    // for each ip, we'll find the estimated count which is essentially the min of all occurences of that ip in the grid
    // the way this helps is that collisions are unavoidable which cause a fake higher count
        // but ofc not all entries of that pkt would have the same collisions so we find the min value 
        // that min is most likely to not have been affected by collision much
    double estimate(uint32_t ip) const {
        double best = cells_[index(0, ip)];
        for (size_t r = 1; r < depth_; ++r)
            best = std::min(best, cells_[index(r, ip)]);
        return best;
    }

    // Set every cell back to 0.
    void clear() { std::fill(cells_.begin(), cells_.end(), 0.0); }

    // Memory used, in cells
    // Depends ONLY on depth x width, never on how many IPs we saw
    size_t memoryCells() const { return depth_ * width_; }

    // Direct access to all cells (the EWMA step will use this to blend two sketches).
    std::vector<double>&       cells()       { return cells_; }
    const std::vector<double>& cells() const { return cells_; }
};
