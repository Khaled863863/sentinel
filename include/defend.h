#ifndef DEFEND_H
#define DEFEND_H

#include <stddef.h>

/*
 * Sprint 2: "Defend Sentinel" - a human player against the hard attacker bot.
 *
 * It is played in turns, like a board game:
 *   1. the bot attacks (and sometimes a normal user does something normal),
 *   2. the board is redrawn: score, active defenses, last events, IPs seen,
 *   3. the player chooses one defensive move.
 * Every attack the player stops gives the player a point. Every attack that gets
 * through gives the bot a point (a tie goes to the player). If enough password guesses get through,
 * it cracks the admin password and wins at once. Blocking a normal user costs the
 * player a point.
 *
 * The bot's strategy (see defend.c):
 *   - it picks the attack with the best expected value: its learned success rate,
 *     times how much the attack is worth (guesses are worth more as it gets close
 *     to cracking the password), with 10% random exploration;
 *   - it notices which defense stopped it and avoids that attack while the defense
 *     is probably still on;
 *   - hit and run: if the player blocks IPs right after they score, it leaves an IP
 *     as soon as it scores, before it gets blocked;
 *   - it switches to IP ranges the player has not blocked yet;
 *   - it lies low when no attack is worth it (that turn gives the player a point).
 * It never repeats a password guess and only makes valid moves.
 */

#define DEF_TURNS 24            /* length of a game */
#define DEF_IPS 9               /* the bot's addresses: 3 in each of 3 ranges */
#define DEF_CRACK_GUESSES 10     /* password guesses that must get through to crack admin */
#define DEF_MAX_IP_BLOCKS 4     /* IP blocks the player can have at the same time */
#define DEF_IP_BLOCK_TURNS 8
#define DEF_RANGE_BLOCK_TURNS 6
#define DEF_LOCK_TURNS 4
#define DEF_LOCK_COOLDOWN 6     /* turns before the lock can be used again (counted from when it is used) */
#define DEF_FILTER_TURNS 4
#define DEF_FILTER_COOLDOWN 7
#define DEF_RATE_TURNS 4
#define DEF_RATE_COOLDOWN 7
#define DEF_BOT_REST_TURNS 3     /* how long the bot leaves an IP after a hit (it can't know block times) */
#define DEF_LOG 9               /* events shown on the board */
#define DEF_SEEN 12             /* IPs remembered for the "block an IP" list */
#define DEF_IP_LEN 16

typedef enum {
    DA_GUESS = 0,   /* guess the admin password */
    DA_ADMIN_PAGE,  /* try to open an admin-only page */
    DA_FLOOD,       /* flood the server with requests */
    DA_INJECTION,   /* send an injection */
    DA_KINDS,       /* number of attack types */
    DA_WAIT = DA_KINDS, /* the bot lies low this turn */
    DA_NORMAL       /* a normal user, not an attack */
} DefAttack;

typedef enum {
    DM_GIVE_UP = 0,
    DM_BLOCK_IP,
    DM_BLOCK_RANGE,
    DM_LOCK_ADMIN,
    DM_FILTER,
    DM_RATE_LIMIT,
    DM_WATCH
} DefMove;

typedef enum {
    R_THROUGH,         /* the attack worked */
    R_STOPPED_IP,      /* stopped by an IP block */
    R_STOPPED_RANGE,   /* stopped by a range block */
    R_STOPPED_LOCK,    /* stopped by the admin lock */
    R_STOPPED_FILTER,  /* stopped by the injection filter */
    R_STOPPED_RATE,    /* stopped by the rate limit */
    R_WAITED,          /* the bot did nothing */
    R_NORMAL_OK,       /* a normal user, let through */
    R_NORMAL_BLOCKED   /* a normal user the player blocked by mistake */
} DefResult;

typedef struct {
    int turn;
    char ip[DEF_IP_LEN];
    DefAttack kind;
    char detail[48];
    DefResult result;
} DefEvent;

typedef struct {
    char ip[DEF_IP_LEN];
    int turns_left;
} IpBlock;

typedef struct {
    int smart;                  /* 1 = hard strategy, 0 = simple bot (for comparison) */
    char ips[DEF_IPS][DEF_IP_LEN];
    int ip_now;
    int burned[DEF_IPS];        /* turns the bot believes this IP is still blocked */
    int attempts[DA_KINDS];     /* tries of each attack type that reached a defense decision */
    int successes[DA_KINDS];
    int avoid[DA_KINDS];        /* turns to avoid an attack type (its defense is probably on) */
    int last_hit_ip;            /* IP of the last attack that got through, -1 if none */
    int blocks_after_hit;       /* times the defender blocked an IP right after it scored */
    int guesses;                /* password guesses that got through */
    int next_guess;             /* next password from the list: never repeats */
} DefBot;

typedef struct {
    int turn;                   /* 1 .. DEF_TURNS */
    int over;
    int cracked;
    int defender_points;
    int attacker_points;
    int false_blocks;           /* normal users blocked by mistake */

    IpBlock blocks[DEF_MAX_IP_BLOCKS];
    char range[DEF_IP_LEN];     /* blocked range prefix, e.g. "203.0.113." */
    int range_left;
    int lock_left, lock_cool;
    int filter_left, filter_cool;
    int rate_left, rate_cool;

    DefEvent log[DEF_LOG];      /* circular buffer of the latest events */
    int log_count;

    char seen_ips[DEF_SEEN][DEF_IP_LEN];
    int seen_hits[DEF_SEEN];
    int seen_count;

    DefBot bot;                 /* in a network duel only its IPs and guess counter are used */
    char opponent[24];          /* Sprint 3: the human attacker's name ("" = a bot game) */
} DefendGame;

/* Starts a game. smart_bot = 1 for the hard bot. */
void defend_init(DefendGame *g, int smart_bot);

/* The bot (and sometimes a normal user) acts. Fills out[] (room for 2) and returns
 * how many events happened. Updates the scores and may end the game. */
int defend_bot_turn(DefendGame *g, DefEvent out[2]);

/* Applies the player's move. ip_choice is the number in the IP list (1-based) for
 * DM_BLOCK_IP / DM_BLOCK_RANGE. Returns 0 if done, -1 if not allowed (msg says why). */
int defend_apply(DefendGame *g, DefMove move, int ip_choice, char *msg, size_t msg_size);

/* Counts down every timer and moves to the next turn (may end the game). */
void defend_end_turn(DefendGame *g);

/* 1 = player wins (a tie counts for the player), 0 = bot wins. */
int defend_winner(const DefendGame *g);

/* 1 if ip is blocked right now (by an IP block or the range block). */
int defend_ip_blocked(const DefendGame *g, const char *ip, DefResult *why);

const char *defend_attack_name(DefAttack a);

/* Sprint 3: a human attacker plays a turn. ip_choice is 1..DEF_IPS (one of the attacker's
 * IPs) and k is an attack type or DA_WAIT. Same rules and scoring as the bot.
 * Returns the number of events written to out, or -1 if the move is not valid. */
int defend_human_attack(DefendGame *g, int ip_choice, DefAttack k, DefEvent out[2]);

/* Drawing helpers, shared with the network duel. */
void defend_draw_board(const DefendGame *g, const char *message);
void defend_print_moves(void);
const char *defend_result_text(DefResult r);
const char *defend_result_color(DefResult r);

/* The interactive game, started from the attack simulation menu.
 * The player first chooses Easy (simple bot) or Hard (smart bot). */
void defend_play(void);

#endif
