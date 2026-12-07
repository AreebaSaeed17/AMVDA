// main.cpp
// Synthetic scenarios:  ./sim --scenario botnet [--leak R] [--capacity C] [--attack-rate A] ...
// Real dataset:         ./sim --dataset file.csv [--max-packets N] [--stride N] [--add-legit RATE] [--lead-in SECONDS] ...
// Scenarios: none single botnet spoofed pulsing flash nat
//

// Output files:  --out PREFIX  (summary + per-second CSVs)   --log PREFIX  (every packet's fate)
// Common options: --leak R  --capacity C  --adaptive 0|1  --k K  --alpha A  --threshold T  --seed S --min-threshold --window --width --max-drop
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include "baseline.h"
#include "proposed_algo.h"
#include "simulator.h"
#include "traffic_gen.h"
#include "dataset_parser.h"
#include "red.h"
#include "static_limiter.h"
#include "choke.h"
#include "drr.h"

// Run one policer, print every metric, and write the CSV files if asked.
static void runOne(Policer& pol, const std::string& tag, const char* printLabel, const PacketList& packets,
                   const std::string& label, unsigned seed,
                   const std::string& outPrefix, const std::string& logPrefix) {
    FILE* log = nullptr;
    if (!logPrefix.empty()) log = std::fopen((logPrefix + "_" + tag + ".csv").c_str(), "w");
    Metrics m = runSimulation(pol, packets, log);
    if (log) std::fclose(log);
    m.printAll(printLabel);

    if (!outPrefix.empty()) {
        std::string path = outPrefix + "_summary.csv";
        FILE* f = std::fopen(path.c_str(), "a");           // append: one row per run
        if (f) {
            std::fseek(f, 0, SEEK_END);
            if (std::ftell(f) == 0) Metrics::writeSummaryHeader(f);   // new file -> header first
            m.writeSummaryRow(f, label, tag, seed);
            std::fclose(f);
        }
        m.writeTimeSeries(outPrefix + "_" + tag + "_timeseries.csv");
    }
}

int main(int argc, char** argv) {
    std::string scenario = "single", datasetPath;
    double leakRate = -1.0;               // -1 = not given (dataset mode then picks one)
    size_t capacity = 50;
    long spreadAttackers = 0;
    unsigned seed = 42;
    double addLegit = 200.0;              // dataset mode: extra synthetic benign packets/s (0 = none)
    double leadIn = 10.0;                 // dataset mode: seconds of benign-only traffic BEFORE the dataset starts
    std::string outPrefix, logPrefix;     // --out / --log: where to write CSV files
    DatasetOptions dopt;
    ScenarioParams sp;
    ProposedParams pp;
    StaticParams stp;
    pp.adaptive = true;                   // main uses the adaptive threshold by default

    // Read command-line options in pairs: --name value
    for (int i = 1; i + 1 < argc; i += 2) {
        const char* a = argv[i]; const char* v = argv[i + 1];
        if      (!std::strcmp(a, "--scenario"))    scenario = v;
        else if (!std::strcmp(a, "--dataset"))     datasetPath = v;
        else if (!std::strcmp(a, "--max-packets")) dopt.maxPackets = (size_t)std::atof(v);
        else if (!std::strcmp(a, "--stride"))      dopt.stride = std::atoi(v);
        else if (!std::strcmp(a, "--add-legit"))   addLegit = std::atof(v);
        else if (!std::strcmp(a, "--lead-in"))     leadIn = std::atof(v);
        else if (!std::strcmp(a, "--out"))         outPrefix = v;
        else if (!std::strcmp(a, "--log"))         logPrefix = v;
        else if (!std::strcmp(a, "--leak"))        leakRate = std::atof(v);
        else if (!std::strcmp(a, "--capacity"))    capacity = (size_t)std::atof(v);
        else if (!std::strcmp(a, "--attack-rate")) sp.attackRate = std::atof(v);
        else if (!std::strcmp(a, "--threshold"))   pp.threshold = std::atof(v);
        else if (!std::strcmp(a, "--adaptive"))    pp.adaptive = std::atoi(v) != 0;
        else if (!std::strcmp(a, "--k"))           pp.k = std::atof(v);
        else if (!std::strcmp(a, "--alpha"))       pp.alpha = std::atof(v);
        else if (!std::strcmp(a, "--min-threshold")) pp.minThreshold = std::atof(v);
        else if (!std::strcmp(a, "--window"))        pp.windowSize   = std::atof(v);
        else if (!std::strcmp(a, "--width"))         pp.width        = (size_t)std::atof(v);
        else if (!std::strcmp(a, "--max-drop"))      pp.maxDropProb  = std::atof(v);
        else if (!std::strcmp(a, "--static-limit")) stp.limit = std::atol(v);
        else if (!std::strcmp(a, "--seed"))        seed = (unsigned)std::atoi(v);
        else if (!std::strcmp(a, "--spread-attackers")) spreadAttackers = std::atol(v);
        else { std::fprintf(stderr, "unknown option %s\n", a); return 1; };
        
    }
    if (pp.windowSize <= 0)                       { std::fprintf(stderr, "--window must be > 0\n");     return 1; }
    if (pp.width < 1)                             { std::fprintf(stderr, "--width must be >= 1\n");     return 1; }
    if (pp.maxDropProb < 0 || pp.maxDropProb > 1) { std::fprintf(stderr, "--max-drop must be 0..1\n"); return 1; }

    std::mt19937 rng(seed);                       // same seed = same result every run
    PacketList packets;

    if (!datasetPath.empty()) {
        // ---- real dataset ----
        DatasetStats st; std::string err;
        if (!loadDataset(datasetPath, dopt, packets, st, err)) {
            std::fprintf(stderr, "error: %s\n", err.c_str());
            return 1;
        }
        if (dopt.stride < 1) { std::fprintf(stderr, "--stride must be >= 1\n"); return 1; }
        st.print();

        if (spreadAttackers > 0) {
        std::uniform_int_distribution<uint32_t> bot(0, (uint32_t)spreadAttackers - 1);
        for (Packet& p : packets)
            if (p.isAttack) p.srcIP = BOTNET_IP_BASE + bot(rng);
        std::printf("spread the attack packets over %ld synthetic bot IPs (about %.1f pkt/s each)\n",
                    spreadAttackers, st.duration > 0 ? st.attackPackets / st.duration / spreadAttackers : 0.0);
}

        // The policer learns what "normal" looks like during its first few windows (warmup), so it
        // must see some normal traffic before the attack. We push the dataset back by `leadIn`
        // seconds and fill that gap with benign traffic ("the network was running normally first").
        for (Packet& p : packets) p.time += leadIn;
        double total = st.duration + leadIn;

        // The proposal tops up the (small) benign traffic with a simple generator.
        if (addLegit > 0 && total > 0) {
            PacketList extra = genLegit(rng, total, addLegit);
            packets.insert(packets.end(), extra.begin(), extra.end());
            st.benignPackets += extra.size();
            std::printf("added %zu synthetic benign packets (%.0f pkt/s from %u IPs), %.0f s benign-only lead-in\n",
                        extra.size(), addLegit, (unsigned)LEGIT_USERS, leadIn);
        }
        // The bucket must be able to carry normal traffic but not the attack, so by default
        // we set the leak rate to 1.5x the average benign rate. Override with --leak.
        if (leakRate < 0) {
            double benignRate = total > 0 ? st.benignPackets / total : 100.0;
            leakRate = std::max(1.0, 1.5 * benignRate);
        }
        std::printf("dataset mode  leak=%.1f/s  capacity=%zu\n", leakRate, capacity);
    } else {
        // ---- synthetic scenario ----
        if (leakRate < 0) leakRate = 200.0;
        packets = buildScenario(scenario, rng, sp);
        std::printf("scenario=%s  leak=%.0f/s  capacity=%zu  packets=%zu\n",
                    scenario.c_str(), leakRate, capacity, packets.size());
    }

    std::string label = datasetPath.empty() ? scenario : "dataset";

    BaselinePolicer baseline(capacity, leakRate);
    runOne(baseline, "baseline", "Baseline:", packets, label, seed, outPrefix, logPrefix);

    pp.capacity = capacity;               // the proposed policer uses the same bucket
    pp.leakRate = leakRate;
    ProposedPolicer proposed(pp);
    runOne(proposed, "proposed", "Proposed:", packets, label, seed, outPrefix, logPrefix);

    RedParams rp;     rp.capacity = capacity; rp.leakRate = leakRate;
    RedPolicer red(rp);
    runOne(red, "red", "RED:", packets, label, seed, outPrefix, logPrefix);

    stp.capacity = capacity;
    stp.leakRate = leakRate;
    StaticLimiter staticLim(stp);
    runOne(staticLim, "static", "Static limiter:", packets, label, seed, outPrefix, logPrefix);
    
    ChokeParams cp;   cp.capacity = capacity; cp.leakRate = leakRate;
    ChokePolicer choke(cp);
    runOne(choke, "choke", "CHOKe:", packets, label, seed, outPrefix, logPrefix);

    DrrParams dp;     dp.capacity = capacity; dp.leakRate = leakRate;
    DrrPolicer drr(dp);
    runOne(drr, "drr", "DRR:", packets, label, seed, outPrefix, logPrefix);


    return 0;
}
