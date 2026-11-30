#!/bin/sh
# Sprint 3 test: two sentinel programs play a whole network duel over TCP on this machine.
#   sh tests/duel_test.sh            normal game, then a game where the attacker is too slow
#   CHECK=helgrind sh tests/duel_test.sh   also run the host under Valgrind's Helgrind (thread checker)
#   CHECK=memcheck sh tests/duel_test.sh   also run the host under Valgrind's Memcheck
PORT=${1:-6200}
DATA=$(mktemp -d)
FAIL=0

case "$CHECK" in
    helgrind) WRAP="valgrind --tool=helgrind --error-exitcode=9 --log-file=$DATA/valgrind.txt" ;;
    memcheck) WRAP="valgrind --leak-check=full --error-exitcode=9 --log-file=$DATA/valgrind.txt" ;;
    *) WRAP="" ;;
esac

# Removes the "clear screen" codes so the saved output can be printed.
clean() { sed 's/\x1b\[[0-9;]*[HJ]//g' "$1"; }

# Defender: lock admin, block IP 1, filter, rate limit, block range of IP 2, then watch.
defender_moves() { printf '3\n1\n1\n4\n5\n2\n2\n'; i=0; while [ $i -lt 40 ]; do echo 6; i=$((i+1)); done; }
# Attacker: an IP (1-9) and an attack (1-5) every turn.
attacker_moves() { for t in 1 2 3 4 5 6 7 8; do printf '1\n1\n4\n2\n8\n3\n'; done; }

echo "=== Game 1: a normal duel (Khaled defends, Rawad attacks)"
defender_moves > "$DATA/def.txt"
attacker_moves > "$DATA/att.txt"
mkdir -p "$DATA/h" "$DATA/j"
SENTINEL_DIR="$DATA/h" SENTINEL_SEED=3 SENTINEL_DUEL_PORT=$PORT \
    $WRAP ./sentinel --duel-host khaled < "$DATA/def.txt" > "$DATA/host.out" 2>&1 &
HOST=$!
sleep 2
SENTINEL_DIR="$DATA/j" SENTINEL_DUEL_PORT=$PORT \
    ./sentinel --duel-join 127.0.0.1 rawad < "$DATA/att.txt" > "$DATA/join.out" 2>&1
JOIN_STATUS=$?
wait $HOST
HOST_STATUS=$?

echo "--- host (defender) end of game:"; clean "$DATA/host.out" | tail -4
echo "--- join (attacker) end of game:"; clean "$DATA/join.out" | tail -4
if [ $HOST_STATUS -ne 0 ] || [ $JOIN_STATUS -ne 0 ] || ! grep -q "GAME OVER" "$DATA/join.out"; then
    echo "FAIL: game 1 did not finish on both machines (host $HOST_STATUS, join $JOIN_STATUS)"; FAIL=1
else
    echo "PASS: game 1 finished on both machines"
fi
if [ -n "$WRAP" ]; then
    echo "--- $CHECK on the host:"; grep -E "ERROR SUMMARY|in use at exit" "$DATA/valgrind.txt"
fi

echo
echo "=== Game 2: the attacker is too slow (1 second per turn)"
mkdir -p "$DATA/h2" "$DATA/j2"
WRAP2=$(echo "$WRAP" | sed "s|valgrind.txt|valgrind2.txt|")
SENTINEL_DIR="$DATA/h2" SENTINEL_SEED=3 SENTINEL_DUEL_PORT=$((PORT+1)) SENTINEL_DUEL_SECONDS=1 \
    $WRAP2 ./sentinel --duel-host khaled < "$DATA/def.txt" > "$DATA/host2.out" 2>&1 &
HOST=$!
sleep 1
(sleep "${SLOW:-4}"; attacker_moves) | SENTINEL_DIR="$DATA/j2" SENTINEL_DUEL_PORT=$((PORT+1)) \
    ./sentinel --duel-join 127.0.0.1 rawad > "$DATA/join2.out" 2>&1
wait $HOST
if grep -q "Time is up" "$DATA/join2.out" && grep -q "lying low" "$DATA/host2.out"; then
    echo "PASS: the clock thread ended the slow turns (they count as lying low)"
else
    echo "FAIL: no timeout seen"; FAIL=1
fi
clean "$DATA/host2.out" | tail -3
if [ -n "$WRAP" ]; then
    echo "--- $CHECK on the host:"; grep -E "ERROR SUMMARY|in use at exit" "$DATA/valgrind2.txt"
fi

rm -rf "$DATA"
[ $FAIL -eq 0 ] && echo "Duel test passed." || echo "Duel test FAILED."
exit $FAIL
