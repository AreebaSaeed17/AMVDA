#pragma once
#include <deque>
#include <cstddef>
#include "packet.h"


class LeakyBucket {
public:

    // List initializer {constructor}

    // capacity = max packets the queue can hold
    // leakRate = packets released per simulated second
    LeakyBucket(size_t capacity, double leakRate)

        : capacity_(capacity), leakRate_(leakRate),
          lastTime_(0.0), leakCredit_(0.0) {}


    // Try to add a packet {passed as input arg}
                // Returns true if accepted, false if tail-dropped

    // first drain time or let it pass, this way old pkts leak out
    // after that, if queue gets full start tail dropping the pkts
                // tail drop means that the new pkt coming at the tail gets dropped
    // if the queue is still not full, simply accept the pkts
    bool enqueue(const Packet& p) {
        drain(p.time);   
        if (queue_.size() >= capacity_)      
            return false;

        else{
            queue_.push_back(p);                
        return true;}
    }

    // helper funcs 
    size_t size() const     { return queue_.size(); }
    size_t capacity() const { return capacity_; }
    double leakRate() const { return leakRate_; }


private:
    // core idea of this func: Given the current time, remove packets that should already have leaked
    // each leak from bucket isnt considered an event
    
    void drain(double now) {
        double elapsed = now - lastTime_;       
        lastTime_ = now;      // update clock for next calc

        // how many pkts should leak
                // e.g. 0.5s * 10 pkts/s = 5 credits
        leakCredit_ += elapsed * leakRate_;              

        // keep the whole part of the leakcredit
        // the "whole number" pkts leaks out
        // while the partial "decimal" pkt gets owed and will leak next time
                    // update the leakcredit by removing the toleak pkts {whole pkts}
        size_t toLeak = static_cast<size_t>(leakCredit_);  
        leakCredit_ -= toLeak;                             

        // keep dequeueing the elements based on above calculation
        // pop happens based on FIFO {remove oldest pkt from front}
        while (toLeak > 0 && !queue_.empty()) {
            queue_.pop_front();                   
            --toLeak;
        }

        // if the bucket is empty, it can't "save up" leaking for later.
        // Without this, a long idle period would let a later burst through unrealistically
        // All unused leak capacity is discarded if bucket has gotten empty.
        if (queue_.empty())
            leakCredit_ = 0.0;
    }

    size_t capacity_;
    double leakRate_;
    double lastTime_;
    double leakCredit_;          
    std::deque<Packet> queue_;
};


// LeakyBucket simulates a fixed-rate output queue: 
        // packets are stored in a FIFO queue, old packets "leak out" over time at leakRate_
        // and any new packet arriving when the queue has reached capacity_ is dropped