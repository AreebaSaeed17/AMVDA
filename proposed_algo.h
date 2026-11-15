/* this is the first direct implementation of my proposed algo for this project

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
*/

// this code only tracks score for each source sending the traffic and isnt involved in any pkt dropping