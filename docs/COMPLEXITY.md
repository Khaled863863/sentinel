# Complexity analysis

Notation: U = number of users, L = password length, S = sources tracked by the detector
(at most 64), A = accounts tracked (at most 64), K = number of signatures (10),
n = length of a request, m = length of a signature (at most 13), W = window capacity (32),
T = attack types (4), P = injection payloads (8), B = flood burst (20).

## Part 1: accounts and access

| Operation | Function | Time | Why |
| --- | --- | --- | --- |
| Find a user | `userdb_find` | O(log U) | Binary search on the sorted array |
| Add a user | `userdb_add` | O(U) | O(log U) to find the spot, O(U) to shift the array with `memmove` |
| Grow the array | `ensure_capacity` | O(1) amortized | Capacity doubles, so copies add up to O(U) over U inserts |
| Load the database | `userdb_load` | O(U log U) | The file is saved sorted, so each insert lands at the end (no shifting) |
| Hash a password | `hash_password` | O(L) | One pass over salt + password, then 1000 rounds of constant work |
| Is this action allowed? | `access_allowed` | O(1) | One lookup in the role x feature table |
| Login | `auth_login` | O(log U + L) | Find the user, then hash |

The "is this action allowed?" check plays the role of "does this move complete a box?" in
Dots and Boxes: it runs after every action, so it must be fast. A table lookup is O(1).

## Part 2: the intrusion detector

| Operation | Function | Time | Space |
| --- | --- | --- | --- |
| Add an event to a sliding window | `window_add` | O(1) amortized | O(W) per window |
| Find a source / account | `get_source`, `get_account` | O(S), O(A) | O(S + A) |
| Build KMP tables | `prepare_signatures` | O(K m), done once | O(K m) |
| Signature check | `signature_match` | O(K (n + m)) | O(n) |
| Process one event | `detector_process` | O(S + A + K (n + m)) | - |

Sliding window: each timestamp is added once and removed once, so over E events the total
work is O(E), which is O(1) per event. Re-counting the whole history instead would be O(E) per event.

KMP vs. naive search: naive search compares the signature at every position, O(n m) per
signature. KMP never moves backwards in the text thanks to the failure table, so it is
O(n + m). With K signatures: O(K (n + m)) instead of O(K n m).

S and A are capped at 64, so in practice every detector step is bounded by a constant. With
many more sources, a hash table would make the lookup O(1) on average.

## Part 2: the attacker bot

| Operation | Function | Time |
| --- | --- | --- |
| Choose an attack type | `choose_kind` | O(T) |
| Choose an injection payload | `choose_payload` | O(P) |
| Produce one action | `bot_act` | O(1), or O(B) for a flood |
| Learn from the result | `bot_feedback` | O(T) |

The strategy is "epsilon-greedy": with probability 15% the bot explores a random attack type,
otherwise it picks the type with the best smoothed success rate (successes + 1) / (attempts + 2).
When it is caught it changes IP, doubles its delay (up to 8 ticks) to stay under the detector's
limits, and re-chooses. Each decision is O(T); a whole simulation of R ticks costs
O(R x (events per tick) x cost of detector_process).

## Part 3: server

Each command costs O(log U) for the database plus one detector step. All threads share one
lock per data structure, so commands from different clients that touch the same structure run
one after another (the critical sections are short).

## How to measure (optional, for the report)

Time the simulation with `time ./build/test_sentinel`, or write a small loop that calls
`kmp_find` and a naive search on texts of 1,000 to 100,000 characters and compare the times.

## Sprint 2: Defend Sentinel (human vs. the hard bot)

I = the bot's IPs (9), K = attack types (4), B = IP block slots (4), S = IPs shown in the list (12),
T = turns in a game (24).

| Step | Function | Time |
| --- | --- | --- |
| Pick an IP (prefer ranges the player has not hit) | `choose_ip` | O(I^2): for each IP, count blocked IPs in its range |
| Pick an attack (best expected value, 10% explore) | `choose_attack` | O(K) |
| Learn from the result | `bot_learn` | O(1), or O(I) after a range block |
| Check if an IP is blocked | `defend_ip_blocked` | O(B) |
| Remember an IP for the list | `remember_ip` | O(S) |
| One whole turn | `defend_bot_turn` | O(I^2 + K + B + S) |
| A whole game | | O(T (I^2 + K + B + S)) |

Expected value of an attack k: `(successes + 1) / (attempts + 2) x value(k)`, where a password guess is
worth `1 + 2 x guesses / 10` (it becomes more valuable as the bot gets closer to cracking the password),
and the success chance drops to 0.05 while the bot believes the matching defense is on.

Measured over 500 games against scripted defenders (`tests` and our measurement program):

| Defender strategy | Smart bot wins | Simple bot wins |
| --- | --- | --- |
| Does nothing | 500 / 500 | 500 / 500 |
| Random moves | 500 / 500 | 490 / 500 |
| Reacts to every hit | 500 / 500 | 443 / 500 |
| Locks admin early | 499 / 500 | 242 / 500 |
| Range-blocks first | 496 / 500 | 185 / 500 |
| Pre-blocks IPs that attacked before | 289 / 500 | 132 / 500 |

Only a defender who thinks ahead beats the smart bot, and the smart bot beats the simple one against
every defender.

## Sprint 3: Network duel (two players on two VMs)

The game rules are the same as Sprint 2, so one turn of the game is still O(K + B + S) for the
attack and the defense (no bot strategy is needed: the attacker is a person).

| Step | Function | Time |
| --- | --- | --- |
| Read a move message | `duel_parse_move` | O(m), m = message length (at most 4096) |
| Play the attacker's move | `defend_human_attack` | O(B + S) |
| Build the attacker's screen | `duel_attacker_view` | O(L + I), L = events shown (9), I = IPs (9) |
| Send or receive one message | `send_frame` / `recv_frame` | O(m) |
| Wait for a move | `poll` every 200 ms | at most 30 s per turn (the clock) |
| Clock thread | `clock_main` | one wake-up per second, O(1) each |

Locks: the clock thread and the game thread share `seconds_left` and `expired`. Every read and write
holds the clock's mutex, so each access is O(1) and the two threads never see half-updated values.
`turnclock_stop` signals the condition variable, so the clock thread wakes at once instead of finishing
its second, and then joins it (the same lesson as the server: always join your threads).
