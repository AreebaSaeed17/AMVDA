// Tests for the CIC-DDoS2019 parser, using a tiny hand-made CSV in the same format
// (note the leading spaces in the header names: the real files have them too).
#include <cstdio>
#include <cmath>
#include <fstream>
#include "../dataset_parser.h"

static int failures = 0;
#define CHECK(cond, msg) do { if (cond) std::printf("  PASS: %s\n", msg); \
                              else { std::printf("  FAIL: %s\n", msg); ++failures; } } while (0)
static bool near(double a, double b) { return std::fabs(a - b) < 1e-6; }

static const char* TMP = "test_tmp_dataset.csv";

static void writeCSV() {
    std::ofstream f(TMP);
    f << "Flow ID, Source IP, Source Port, Destination IP, Destination Port, Protocol, Timestamp, Flow Duration, Total Fwd Packets, Label\r\n";
    f << "f1,192.168.1.5,1234,10.0.0.1,80,6,2018-12-01 10:00:00.000000,2000000,10,BENIGN\r\n";
    f << "f2,172.16.0.5,1,10.0.0.1,80,17,2018-12-01 10:00:01.500000,1000000,100,DrDoS_DNS\r\n";
    f << "f3,192.168.1.6,1,10.0.0.1,80,6,2018-12-01 10:00:03.000000,0,5,BENIGN\r\n";
    f << "f4,not_an_ip,1,10.0.0.1,80,6,2018-12-01 10:00:04.000000,1000,3,BENIGN\r\n";   // bad IP
    f << "Flow ID, Source IP, Source Port, Destination IP, Destination Port, Protocol, Timestamp, Flow Duration, Total Fwd Packets, Label\r\n"; // repeated header
    f << "f6,192.168.1.7,1,10.0.0.1,80,6,2018-12-01 10:00:05.000000,1000,0,BENIGN\r\n";  // zero packets
}

int main() {
    writeCSV();

    std::printf("Test 1: parse a small file\n");
    {
        PacketList pk; DatasetStats st; std::string err;
        bool ok = loadDataset(TMP, DatasetOptions(), pk, st, err);
        CHECK(ok, "file loads");
        CHECK(st.flowsUsed == 3, "3 valid flows used");
        CHECK(st.rowsSkipped == 3, "3 bad rows skipped (bad IP, repeated header, zero packets)");
        CHECK(pk.size() == 115, "10 + 100 + 5 = 115 packets");
        CHECK(st.benignPackets == 15 && st.attackPackets == 100, "15 benign, 100 attack packets");
        CHECK(st.benignIPs == 2 && st.attackIPs == 1, "2 benign IPs, 1 attack IP");

        double minT = 1e18, maxT = -1;
        for (auto& p : pk) { minT = std::min(minT, p.time); maxT = std::max(maxT, p.time); }
        CHECK(near(minT, 0.0), "earliest packet is at t = 0");
        CHECK(near(st.duration, maxT), "duration = time of the last packet");
    }

    std::printf("Test 2: packets are spread evenly over the flow\n");
    {
        PacketList pk; DatasetStats st; std::string err;
        loadDataset(TMP, DatasetOptions(), pk, st, err);
        // flow 1: 10 packets over 2 s starting at t=0  -> 0, 0.2, 0.4 ... 1.8
        double t0 = 1e18, t9 = -1;
        for (auto& p : pk) if (p.srcIP == 3232235781u) { t0 = std::min(t0, p.time); t9 = std::max(t9, p.time); }
        CHECK(near(t0, 0.0) && near(t9, 1.8), "flow 1 spans 0.0 .. 1.8 (spacing 0.2)");
        // flow 2: starts 1.5 s later, 100 packets over 1 s -> 1.5 .. 2.49
        double a0 = 1e18, a9 = -1;
        for (auto& p : pk) if (p.isAttack) { a0 = std::min(a0, p.time); a9 = std::max(a9, p.time); }
        CHECK(near(a0, 1.5) && near(a9, 2.49), "flow 2 spans 1.5 .. 2.49");
        // flow 3 has duration 0: all 5 packets at t = 3.0
        int at3 = 0;
        for (auto& p : pk) if (p.srcIP == 3232235782u && near(p.time, 3.0)) ++at3;
        CHECK(at3 == 5, "zero-duration flow: all 5 packets at t = 3.0");
    }

    std::printf("Test 3: labels and IPs are copied correctly\n");
    {
        PacketList pk; DatasetStats st; std::string err;
        loadDataset(TMP, DatasetOptions(), pk, st, err);
        bool good = true;
        for (auto& p : pk) {
            bool isAttackIP = (p.srcIP == (172u << 24 | 16u << 16 | 5u));
            if (p.isAttack != isAttackIP) good = false;
        }
        CHECK(good, "only 172.16.0.5 is labelled attack");
    }

    std::printf("Test 4: maxPackets and stride\n");
    {
        PacketList pk; DatasetStats st; std::string err;
        DatasetOptions o; o.maxPackets = 10;
        loadDataset(TMP, o, pk, st, err);
        CHECK(pk.size() == 10, "maxPackets = 10 stops after the first flow");

        PacketList pk2; DatasetStats st2;
        DatasetOptions o2; o2.stride = 2;
        loadDataset(TMP, o2, pk2, st2, err);
        CHECK(pk2.size() == 15, "stride = 2 keeps flows 1 and 3 (10 + 5 packets)");
    }

    std::printf("Test 5: errors are reported\n");
    {
        PacketList pk; DatasetStats st; std::string err;
        CHECK(!loadDataset("no_such_file.csv", DatasetOptions(), pk, st, err), "missing file -> false");
        std::ofstream f("test_tmp_bad.csv"); f << "a,b,c\n1,2,3\n"; f.close();
        CHECK(!loadDataset("test_tmp_bad.csv", DatasetOptions(), pk, st, err), "missing columns -> false");
        std::remove("test_tmp_bad.csv");
    }

    std::remove(TMP);
    std::printf(failures ? "\n%d TEST(S) FAILED\n" : "\nAll tests passed\n", failures);
    return failures;
}
