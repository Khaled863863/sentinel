#ifndef DUEL_H
#define DUEL_H

#include <stddef.h>

#include "defend.h"

/*
 * Sprint 3: Network Duel. Two players on two machines play against each other.
 *
 *   VM 1 (host):  the defender. It runs the game, so it is the only one that
 *                 knows the whole board (the "server" of the game).
 *   VM 2 (join):  the attacker. It only sees what a real attacker would see:
 *                 its own attacks and whether they got through.
 *
 * The rules and scoring are the same as Defend Sentinel (Sprint 2); only the
 * attacker is a person instead of the bot. Every turn has a time limit that a
 * clock thread counts down (see turnclock.h). If the attacker is too slow, the
 * turn counts as lying low; if the defender is too slow, they lose their move.
 *
 * Messages (sent with send_frame, so they are XOR encrypted like Part 3):
 *   join -> host   HELLO <name>
 *   host -> join   WELCOME <name>
 *   host -> join   SCREEN\n<text>        the attacker's board, ready to print
 *   host -> join   ASK <turn> <seconds>   your move
 *   join -> host   MOVE <turn> <ip 1-9> <attack 1-5>
 *   host -> join   ERR <text> | TIMEOUT
 *   host -> join   OVER\n<text>          final board and the winner
 */

#define DUEL_PORT 5556
#define DUEL_TURN_SECONDS 30
#define DUEL_NAME_LEN 17

/* Reads "MOVE <turn> <ip> <attack>". On success sets *ip (1..DEF_IPS) and *kind (a DefAttack,
 * DA_WAIT for "lie low") and returns 0. Returns -2 if the move is for another turn
 * (it arrived too late), -1 if it is not a valid move. */
int duel_parse_move(const char *msg, int turn, int *ip, DefAttack *kind);

/* Writes the attacker's view of the game into buf: the scores, the attacker's own
 * attacks and their results, its IPs and the attack list. defender = the host's name. */
void duel_attacker_view(const DefendGame *g, const char *defender, const char *message, char *buf, size_t size);

/* Host a duel on this machine (you defend). Returns 0 when the game ended normally. */
int duel_host(const char *my_name, int port, int seconds);

/* Join a duel on another machine (you attack). Returns 0 when the game ended normally. */
int duel_join(const char *my_name, const char *host, int port);

#endif
