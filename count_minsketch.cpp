/*
this is the implementation of core data structure

A Count-Min Sketch (CMS) is a probabilistic data structure that:
    Keeps approximate packet counts using fixed memory.
    Instead of remembering every IP separately, it stores only a small table of counters.
*/
#pragma once
#include <vector>
#include <cstdint>
#include <random>
#include <algorithm>
#include <cstddef>

class CountMinSketch {
    // defining the attributes 
    private:
    static const uint64_t PRIME = 2147483647ULL;   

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

