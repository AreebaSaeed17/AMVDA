/* this is the first direct implementation of my proposed algo for this project

// STEP 1: track a score for every source IP.
// STEP 2: use the score to drop packets, with a FIXED threshold T.

                                            STEP 1:
what the count min sketch was doing?    counting total ip occurences over the whole timeframe
what i want to implement now?           finding the amount of activity of that ip sent 

this algorithm keeps 2 count min sketch tables
    counts sketch = Tracks packets seen in the current window of time
                    eg 50 pkts come from IP hashed as eg 2 in 1 second

    score  sketch = tracks long term behavior
                    instead of raw traffic, it stores exponentially-weighted average of recent traffic

at the end of each window:
    Use counts counted during that window
    Update scores
    Clear counts
    Start counting again

How the score gets updated??
    done via EWMA
        score = alpha * count + (1 - alpha) * score  

    alpha is how much we trust the newest window vs. the history:
        eg if alpha = 0.3 -> 30% newest window, 70% history (smooth, slow to react)
              alpha = 0.9 -> mostly the newest window (jumpy, fast to react)

How does the score help and what does it do?
    it monitors the activeness of the ip
    if it slows down, its score starts falling and vice versa
    now if an ip has became inactive and has count of 0 for the new counting,
        its score keeps shrinking and ultimately gets "forgiven" overtime
This is DECAY


Where does the Countminsketch come in?
    since the cms stores counters for each ip and not the actual ip,
    the memory stays fixed no matter how many ips come into the picture

extra notes:
-each time a pkt comes, count gets updated
-score is updated only when a window ends
-to handle a new pkt, all prev windows must close
    {for eg multiple windows incase of inactivity}

                                            STEP 2:

Now based on the score of each sender ip, calculate the probability of drop
estimate() gives the score
the more the sender has been sending OVERTIME, the prob that it should be dropped is larger
    The sender's score is compared against threshold T.
        scores under = safe
        T < score < 2T      -> rises linearly from 0 up to maxDropProb
        score >= 2T         -> maxDropProb

        Low score
            ↓
        No drops

        Medium score
            ↓
        Occasional drops

        Very high score
            ↓
        Frequent drops

*/

#pragma once
#include <random>
#include <vector>
#include <algorithm>
#include <cstddef>
#include "policer.h"
#include "leaky_bucket.h"
#include "count_minsketch.h"

struct ProposedParams {
    size_t capacity   = 50;      // leaky bucket size
    double leakRate   = 200.0;   // leaky bucket drain rate (packets/s)

    size_t depth      = 4;       // sketch rows
    size_t width      = 4096;    // sketch columns
    unsigned seed     = 12345;   // sketch hash seed

    double windowSize = 1.0;     // seconds per window
    double alpha      = 0.3;     // EWMA weight

    // STEP 2 parameters
    double threshold   = 20.0;   // T
    double maxDropProb = 0.9;    // maximum drop probability
    unsigned dropSeed  = 777;    // RNG seed for drop decisions

    bool   adaptive      = false;
    double k             = 3.0;
    double minThreshold  = 0.3;
    double avgRate       = 0.05;
    bool   cleanOnly     = true;
    double warmupSeconds = 5.0;
};

// inherit from the base policer class
class ProposedPolicer : public Policer {

private:
    // implements the algo defined above and does all the updates at end of each window
    void endWindow() {
        std::vector<double>&       s = scores_.cells();
        const std::vector<double>& c = counts_.cells();
        for (size_t i = 0; i < s.size(); ++i)
            s[i] = params_.alpha * c[i] + (1.0 - params_.alpha) * s[i];
        counts_.clear();

        // fold this window's average score into the long-term "typical score"
        if (sampleCount_ > 0) {
            double windowAvg = sampleSum_ / sampleCount_;
            if (!avgInit_) { avgScore_ = windowAvg; avgInit_ = true; }
            else {
                double rate = inWarmup() ? 1.0 : params_.avgRate;
                avgScore_ = rate * windowAvg + (1.0 - rate) * avgScore_;
            }
        }
        sampleSum_ = 0.0;
        sampleCount_ = 0;
        ++windowsCompleted_;
    }

    // Combine Source IP and Destination Port into a single 32-bit sketch key
    // so multi-session NAT gateways are not penalized as a single flow.
    uint32_t flowKey(const Packet& p) const {
        return p.srcIP ^ (static_cast<uint32_t>(p.dstPort) * 2654435761U);
    }

    ProposedParams params_;
    LeakyBucket bucket_;
    CountMinSketch counts_;     // this window's counts
    CountMinSketch scores_;     // EWMA scores across windows
    std::mt19937 dropRng_;      // random numbers for the drop decisions
    std::uniform_real_distribution<double> coin_{0.0, 1.0};   // a number in [0, 1)
    double windowEnd_;
    bool started_;
    long windowsCompleted_;
    long policyDrops_, bucketDrops_;
    bool lastPolicyDrop_ = false;
    double sampleSum_ = 0.0;
    long   sampleCount_ = 0;
    double avgScore_ = 0.0;
    bool   avgInit_ = false;


public:
        // building both the sketches with the same seeds
        // the same seed ensures that info regarding that ip gets stored in exact same locations
        // in both sketches
    explicit ProposedPolicer(const ProposedParams& p)
    : params_(p),
      bucket_(p.capacity, p.leakRate),
      counts_(p.depth, p.width, p.seed),
      scores_(p.depth, p.width, p.seed),
      dropRng_(p.dropSeed),
      windowEnd_(0.0),
      started_(false),
      windowsCompleted_(0),
      policyDrops_(0),
      bucketDrops_(0) {}

    std::string name() const override { return "Proposed (step 2: fixed threshold)"; }
bool admit(const Packet& p) override {
        lastPolicyDrop_ = false;
        if (!started_) {
            windowEnd_ = p.time + params_.windowSize;
            started_ = true;
        }
        while (p.time >= windowEnd_) {
            endWindow();
            windowEnd_ += params_.windowSize;
        }

        uint32_t key = flowKey(p);
        counts_.add(key);

        double score = scores_.estimate(key);

        // Congestion gate: only enforce early drops when the queue starts filling (>= 30% capacity)
        bool congested = (bucket_.size() >= static_cast<size_t>(params_.capacity * 0.30));
        double prob = (inWarmup() || !congested) ? 0.0 : dropProbability(score);

        if (prob > 0.0 && coin_(dropRng_) < prob) {
            ++policyDrops_;
            lastPolicyDrop_ = true;
            return false;
        }

        bool accepted = bucket_.enqueue(p);
        if (!accepted) {
            ++bucketDrops_;
        }

        if (accepted && (inWarmup() || !params_.cleanOnly || prob == 0.0)) {
            sampleSum_ += score;
            ++sampleCount_;
        }
        return accepted;
    }

    double dropProbability(double score) const {
        double T = currentThreshold();
        if (score <= T) {
            return 0.0;
        }
        if (score < 2.0 * T) {
            return params_.maxDropProb * (score - T) / T;
        }
        // Extreme flood escalation (> 5T and queue >= 75% full): cap at 0.98
        // to prevent the remaining 10% from overflowing the buffer.
        if (score >= 5.0 * T && bucket_.size() >= static_cast<size_t>(params_.capacity * 0.75)) {
            return 0.98;
        }
        return params_.maxDropProb;
    }


    double currentThreshold() const {
        if (!params_.adaptive) return params_.threshold;
        return std::max(params_.minThreshold, params_.k * avgScore_);
    }

    bool inWarmup() const { return params_.adaptive && windowsCompleted_ * params_.windowSize < params_.warmupSeconds; }
    bool lastDropWasPolicy() const override { return lastPolicyDrop_; }
    size_t trackingMemoryBytes() const override {
        return (counts_.memoryCells() + scores_.memoryCells()) * sizeof(double);
        }

    // Current EWMA score of an IP (packets per window, smoothed)
    // Used by tests and later steps.
    double scoreOf(uint32_t ip) const { return scores_.estimate(ip); }
    long windowsCompleted() const { return windowsCompleted_; }
    long policyDrops() const { return policyDrops_; }   // dropped by our scoring
    long bucketDrops() const { return bucketDrops_; }   // dropped because the bucket was full
    
};