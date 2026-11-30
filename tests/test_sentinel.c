/*
 * Unit tests for Sentinel. Run with: make test
 * Each CHECK prints a line; the program exits with 1 if any check fails.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "access.h"
#include "attacker.h"
#include "auth.h"
#include "defend.h"
#include "duel.h"
#include "hash.h"
#include "ids.h"
#include "input.h"
#include "net.h"
#include "simulation.h"
#include "turnclock.h"

static int g_passed = 0;
static int g_failed = 0;

#define CHECK(cond, name)                                    \
    do {                                                     \
        if (cond) {                                          \
            g_passed++;                                      \
            printf("  [PASS] %s\n", name);                   \
        } else {                                             \
            g_failed++;                                      \
            printf("  [FAIL] %s (line %d)\n", name, __LINE__); \
        }                                                    \
    } while (0)

static void test_hash(void)
{
    char h1[HASH_HEX_LEN + 1], h2[HASH_HEX_LEN + 1], h3[HASH_HEX_LEN + 1];
    char salt1[SALT_LEN + 1], salt2[SALT_LEN + 1];

    printf("Hashing\n");
    generate_salt(salt1);
    generate_salt(salt2);
    CHECK(strlen(salt1) == SALT_LEN, "salt has 16 hex characters");
    CHECK(strcmp(salt1, salt2) != 0, "two salts are different");

    hash_password("secret123", salt1, h1);
    hash_password("secret123", salt1, h2);
    hash_password("secret123", salt2, h3);
    CHECK(strcmp(h1, h2) == 0, "same password + same salt = same hash");
    CHECK(strcmp(h1, h3) != 0, "same password + different salt = different hash");
    CHECK(constant_time_equals("abcdef", "abcdef", 6), "constant_time_equals: equal");
    CHECK(!constant_time_equals("abcdef", "abcdeX", 6), "constant_time_equals: different");
}

static void test_input_rules(void)
{
    printf("Input validation\n");
    CHECK(is_valid_username("khaled_r"), "valid username");
    CHECK(!is_valid_username("ab"), "username too short");
    CHECK(!is_valid_username("bad name"), "username with a space");
    CHECK(!is_valid_username("x';DROP"), "username with symbols");
    CHECK(is_valid_password("Str0ng!pw"), "valid password");
    CHECK(!is_valid_password("12345"), "password too short");
    CHECK(!is_valid_password("has space"), "password with a space");
}

static void test_userdb(void)
{
    UserDB db;
    char path[] = "build/test_users.db";
    time_t now = 1000;
    long idx;

    printf("User database and login\n");
    userdb_init(&db);
    CHECK(userdb_add(&db, "rawad", "password1", ROLE_USER) == 0, "add rawad");
    CHECK(userdb_add(&db, "khaled", "password2", ROLE_ADMIN) == 0, "add khaled");
    CHECK(userdb_add(&db, "alice", "password3", ROLE_USER) == 0, "add alice");
    CHECK(userdb_add(&db, "rawad", "other", ROLE_USER) == -1, "duplicate username rejected");
    CHECK(strcmp(db.users[0].username, "alice") == 0 && strcmp(db.users[2].username, "rawad") == 0,
          "users stay sorted");
    CHECK(userdb_find(&db, "khaled") == 1, "binary search finds khaled");
    CHECK(userdb_find(&db, "nobody") == -1, "binary search: missing user");

    CHECK(auth_login(&db, "khaled", "password2", now, &idx) == AUTH_OK, "correct password");
    CHECK(auth_login(&db, "khaled", "wrong", now, &idx) == AUTH_WRONG_PASSWORD, "wrong password 1");
    CHECK(auth_login(&db, "khaled", "wrong", now, &idx) == AUTH_WRONG_PASSWORD, "wrong password 2");
    CHECK(auth_login(&db, "khaled", "wrong", now, &idx) == AUTH_NOW_LOCKED, "3rd wrong password locks");
    CHECK(auth_login(&db, "khaled", "password2", now + 5, &idx) == AUTH_LOCKED,
          "locked even with the right password");
    CHECK(auth_login(&db, "khaled", "password2", now + LOCKOUT_SECONDS + 1, &idx) == AUTH_OK,
          "unlocked after the lockout time");
    CHECK(auth_login(&db, "ghost", "x", now, &idx) == AUTH_NO_SUCH_USER && idx == -1, "unknown user");

    CHECK(userdb_save(&db, path) == 0, "save to file");
    UserDB copy;
    userdb_init(&copy);
    CHECK(userdb_load(&copy, path) == 0 && copy.count == 3, "load from file");
    CHECK(auth_login(&copy, "alice", "password3", now, &idx) == AUTH_OK, "login works after reload");

    CHECK(userdb_remove(&db, "alice") == 0 && db.count == 2, "remove a user");
    CHECK(userdb_find(&db, "alice") == -1, "removed user is gone");

    userdb_free(&db);
    userdb_free(&copy);
    remove(path);
}

static void test_access(void)
{
    printf("Access control\n");
    CHECK(access_allowed(ROLE_ADMIN, RES_MANAGE_USERS), "admin can manage users");
    CHECK(!access_allowed(ROLE_USER, RES_MANAGE_USERS), "user cannot manage users");
    CHECK(!access_allowed(ROLE_USER, RES_READ_LOG), "user cannot read the log");
    CHECK(access_allowed(ROLE_GUEST, RES_VIEW_PROFILE), "guest can view profile");
    CHECK(!access_allowed(ROLE_GUEST, RES_CHANGE_PASSWORD), "guest cannot change password");
    CHECK(!access_allowed((Role)7, RES_VIEW_PROFILE), "unknown role is denied");
}

static void test_window_and_kmp(void)
{
    TimeWindow w;
    int fail[32];

    printf("Sliding window and KMP\n");
    window_init(&w);
    window_add(&w, 1, 10);
    window_add(&w, 2, 10);
    CHECK(window_add(&w, 5, 10) == 3, "3 events inside the window");
    CHECK(window_add(&w, 12, 10) == 2, "old events leave the window");

    const char *p = "abab";
    kmp_build(p, 4, fail);
    CHECK(fail[0] == 0 && fail[1] == 0 && fail[2] == 1 && fail[3] == 2, "KMP failure table");
    CHECK(kmp_find("xxababyy", 8, p, 4, fail) == 2, "KMP finds the pattern");
    CHECK(kmp_find("xxabayy", 7, p, 4, fail) == -1, "KMP: pattern not present");

    CHECK(signature_match("id=1' OR '1'='1", NULL), "signature: SQL injection");
    CHECK(signature_match("q=1 UNION SELECT pw", NULL), "signature: UNION SELECT (any case)");
    CHECK(signature_match("file=../../etc/passwd", NULL), "signature: path traversal");
    CHECK(!signature_match("GET /home", NULL), "normal request has no signature");
    CHECK(signature_match("x=<iframe src=evil>", NULL), "signature: iframe");
}

static void test_detector(void)
{
    static Detector d;
    Event e;

    printf("Intrusion detector\n");
    detector_init(&d);

    Verdict v = V_ALLOW;
    for (int i = 0; i < BRUTE_LIMIT; i++) {
        event_make(&e, 10 + i, "1.2.3.4", "admin", EV_LOGIN_FAIL, "login");
        v = detector_process(&d, &e);
    }
    CHECK(v == V_BRUTE_FORCE, "brute force caught at the limit");
    event_make(&e, 20, "1.2.3.4", "admin", EV_REQUEST, "GET /");
    CHECK(detector_process(&d, &e) == V_BLOCKED, "attacker is blocked afterwards");
    CHECK(detector_blocked_for(&d, "1.2.3.4", 20) > 0, "blocked_for reports time left");
    event_make(&e, 20 + BLOCK_TICKS, "1.2.3.4", "admin", EV_REQUEST, "GET /");
    CHECK(detector_process(&d, &e) == V_ALLOW, "block ends after BLOCK_TICKS");

    detector_init(&d);
    v = V_ALLOW;
    for (int i = 0; i < FLOOD_LIMIT; i++) {
        event_make(&e, 50, "5.5.5.5", "-", EV_REQUEST, "GET /");
        v = detector_process(&d, &e);
    }
    CHECK(v == V_FLOOD, "flood caught");

    detector_init(&d);
    event_make(&e, 1, "6.6.6.6", "-", EV_REQUEST, "q=1 UNION SELECT x");
    CHECK(detector_process(&d, &e) == V_SIGNATURE, "injection caught by signature");

    detector_init(&d);
    event_make(&e, 1, "7.7.7.7", "-", EV_REQUEST, "GET /home");
    CHECK(detector_process(&d, &e) == V_ALLOW, "normal request allowed");

    /* Attacker changing IPs: each IP stays under the per-IP limit,
     * but the per-account window still catches it. */
    detector_init(&d);
    v = V_ALLOW;
    char ip[24];
    for (int i = 0; i < ACCOUNT_LIMIT; i++) {
        snprintf(ip, sizeof ip, "9.9.%d.1", i);
        event_make(&e, 100 + i, ip, "admin", EV_LOGIN_FAIL, "login");
        v = detector_process(&d, &e);
    }
    CHECK(v == V_DISTRIBUTED_BRUTE, "brute force from many IPs caught");
}

static void test_simulation(void)
{
    SimStats a, b;
    printf("Simulation\n");
    sim_run(0, 0, 42, &a);
    sim_run(0, 0, 42, &b);
    CHECK(a.actions > 0, "the bot attacked");
    CHECK(a.detected + a.missed == a.actions, "every action is counted once");
    CHECK(a.detected == b.detected && a.missed == b.missed, "same seed gives the same result");
}


/* ---------------- Sprint 2: Defend Sentinel ---------------- */

static int ip_number(const DefendGame *g, const char *ip)
{
    for (int i = 0; i < g->seen_count; i++) {
        if (strcmp(g->seen_ips[i], ip) == 0) {
            return i + 1;
        }
    }
    return 0;
}

/* A defender that reacts to every attack that got through (used to measure the bot). */
static void greedy_defender(DefendGame *g, const DefEvent *ev, int n)
{
    char msg[160];
    for (int i = 0; i < n; i++) {
        if (ev[i].kind >= DA_KINDS || ev[i].result != R_THROUGH) {
            continue;
        }
        DefMove m = ev[i].kind == DA_GUESS ? DM_LOCK_ADMIN : ev[i].kind == DA_INJECTION ? DM_FILTER
                  : ev[i].kind == DA_FLOOD ? DM_RATE_LIMIT : DM_BLOCK_IP;
        if (defend_apply(g, m, ip_number(g, ev[i].ip), msg, sizeof msg) == 0) {
            return;
        }
        if (defend_apply(g, DM_BLOCK_IP, ip_number(g, ev[i].ip), msg, sizeof msg) == 0) {
            return;
        }
    }
    defend_apply(g, DM_WATCH, 0, msg, sizeof msg);
}

/* Plays a full game against the greedy defender. Returns 1 if the bot won. */
static int defend_match(int smart, int *repeated_guess)
{
    static DefendGame g;
    DefEvent ev[2];
    char guesses[64][48];
    int count = 0;

    defend_init(&g, smart);
    while (!g.over) {
        int n = defend_bot_turn(&g, ev);
        for (int i = 0; i < n; i++) {
            if (ev[i].kind == DA_GUESS && ev[i].result != R_STOPPED_IP && ev[i].result != R_STOPPED_RANGE) {
                for (int j = 0; j < count; j++) {
                    if (strcmp(guesses[j], ev[i].detail) == 0) {
                        *repeated_guess = 1;
                    }
                }
                if (count < 64) {
                    snprintf(guesses[count++], sizeof guesses[0], "%s", ev[i].detail);
                }
            }
        }
        if (g.over) {
            break;
        }
        greedy_defender(&g, ev, n);
        defend_end_turn(&g);
    }
    return defend_winner(&g) == 0;
}

static void test_defend(void)
{
    static DefendGame g;
    DefEvent ev[2];
    char msg[160];

    printf("Sprint 2: Defend Sentinel\n");
    srand(99);

    /* Defensive moves and their limits. */
    defend_init(&g, 1);
    defend_bot_turn(&g, ev);
    CHECK(g.seen_count >= 1, "the attacker's IP shows up in the IP list");
    CHECK(defend_apply(&g, DM_BLOCK_IP, 1, msg, sizeof msg) == 0, "block an IP");
    CHECK(defend_ip_blocked(&g, g.seen_ips[0], NULL), "blocked IP is blocked");
    CHECK(defend_apply(&g, DM_BLOCK_IP, 1, msg, sizeof msg) == -1, "same IP cannot be blocked twice");
    CHECK(defend_apply(&g, DM_BLOCK_IP, 99, msg, sizeof msg) == -1, "invalid IP number rejected");
    CHECK(defend_apply(&g, DM_LOCK_ADMIN, 0, msg, sizeof msg) == 0, "lock the admin account");
    CHECK(defend_apply(&g, DM_LOCK_ADMIN, 0, msg, sizeof msg) == -1, "lock cannot be reused during its cooldown");
    for (int t = 0; t < DEF_LOCK_COOLDOWN; t++) {
        defend_end_turn(&g);
    }
    CHECK(defend_apply(&g, DM_LOCK_ADMIN, 0, msg, sizeof msg) == 0, "lock works again after the cooldown");

    defend_init(&g, 1);
    defend_bot_turn(&g, ev);
    CHECK(defend_apply(&g, DM_BLOCK_RANGE, 1, msg, sizeof msg) == 0, "block a range");
    char other[DEF_IP_LEN + 4];
    snprintf(other, sizeof other, "%s99", g.range);
    CHECK(defend_ip_blocked(&g, other, NULL), "range block covers every IP in the range");
    CHECK(defend_apply(&g, DM_BLOCK_RANGE, 1, msg, sizeof msg) == -1, "only one range at a time");

    /* The bot avoids an IP once it was stopped from it. */
    defend_init(&g, 1);
    defend_bot_turn(&g, ev);
    char first_ip[DEF_IP_LEN];
    snprintf(first_ip, sizeof first_ip, "%s", ev[0].ip);
    defend_apply(&g, DM_BLOCK_IP, ip_number(&g, first_ip), msg, sizeof msg);
    defend_end_turn(&g);
    int used_blocked_again = 0;
    for (int t = 0; t < 4 && !g.over; t++) {
        int n = defend_bot_turn(&g, ev);
        for (int i = 0; i < n; i++) {
            if (ev[i].kind < DA_KINDS && strcmp(ev[i].ip, first_ip) == 0 && t > 0) {
                used_blocked_again = 1;
            }
        }
        defend_end_turn(&g);
    }
    CHECK(!used_blocked_again, "bot stops using an IP after it was blocked");

    /* Tie goes to the defender, cracking wins for the bot. */
    defend_init(&g, 1);
    g.defender_points = 5;
    g.attacker_points = 5;
    CHECK(defend_winner(&g) == 1, "a tie counts as a win for the defender");
    g.cracked = 1;
    CHECK(defend_winner(&g) == 0, "cracking the password wins for the bot");

    /* Strength: the smart bot against a defender who reacts to every hit. */
    int repeated = 0, smart_wins = 0, simple_wins = 0;
    for (int i = 0; i < 100; i++) {
        smart_wins += defend_match(1, &repeated);
    }
    for (int i = 0; i < 100; i++) {
        simple_wins += defend_match(0, &repeated);
    }
    printf("  smart bot beat the reacting defender %d/100 times, simple bot %d/100\n", smart_wins, simple_wins);
    CHECK(!repeated, "bot never repeats a password guess");
    CHECK(smart_wins >= 90, "smart bot beats a defender who only reacts");
    CHECK(smart_wins > simple_wins, "smart bot is stronger than the simple bot");
}

static void sleep_ms(long ms)
{
    struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&t, NULL);
}

static void test_duel(void)
{
    printf("Network duel (Sprint 3)\n");
    int ip = 0;
    DefAttack kind = DA_KINDS;

    CHECK(duel_parse_move("MOVE 3 2 1", 3, &ip, &kind) == 0 && ip == 2 && kind == DA_GUESS, "a move is read correctly");
    CHECK(duel_parse_move("MOVE 3 9 5", 3, &ip, &kind) == 0 && kind == DA_WAIT, "attack 5 means lying low");
    CHECK(duel_parse_move("MOVE 2 1 1", 3, &ip, &kind) == -2, "a late move from an old turn is recognized");
    CHECK(duel_parse_move("MOVE 3 10 1", 3, &ip, &kind) == -1 && duel_parse_move("MOVE 3 1 6", 3, &ip, &kind) == -1,
          "an IP or attack out of range is refused");
    CHECK(duel_parse_move("HELLO", 3, &ip, &kind) == -1 && duel_parse_move("MOVE 3 1 1 x", 3, &ip, &kind) == -1,
          "a message that is not a move is refused");

    static DefendGame g;
    DefEvent ev[2];
    char msg[160];
    srand(5);
    defend_init(&g, 0);
    CHECK(defend_human_attack(&g, 0, DA_GUESS, ev) == -1 && defend_human_attack(&g, 1, DA_NORMAL, ev) == -1,
          "the human attacker can only make valid moves");
    defend_human_attack(&g, 1, DA_GUESS, ev);
    CHECK(ev[0].result == R_THROUGH && g.attacker_points == 1 && g.bot.guesses == 1, "an attack nobody stops gets through");
    CHECK(g.bot.attempts[DA_GUESS] == 0, "a human attack does not train the bot");

    defend_apply(&g, DM_LOCK_ADMIN, 0, msg, sizeof msg);
    defend_end_turn(&g);
    defend_human_attack(&g, 1, DA_GUESS, ev);
    CHECK(ev[0].result == R_STOPPED_LOCK && g.defender_points >= 1, "the admin lock stops a human's guess too");

    int pos = 1; /* find the attacker's first IP in the defender's list */
    for (int i = 0; i < g.seen_count; i++) {
        if (strcmp(g.seen_ips[i], g.bot.ips[0]) == 0) {
            pos = i + 1;
        }
    }
    defend_apply(&g, DM_BLOCK_IP, pos, msg, sizeof msg);
    defend_end_turn(&g);
    defend_human_attack(&g, 1, DA_ADMIN_PAGE, ev);
    int blocked = ev[0].result == R_STOPPED_IP;
    defend_end_turn(&g);
    defend_human_attack(&g, 2, DA_ADMIN_PAGE, ev);
    CHECK(blocked && ev[0].result == R_THROUGH, "a blocked IP is stopped, another IP still gets through");

    int before = g.defender_points;
    defend_human_attack(&g, 2, DA_WAIT, ev);
    CHECK(ev[0].result == R_WAITED && g.defender_points >= before + 1 - (ev[1].result == R_NORMAL_BLOCKED),
          "lying low gives the defender a point");

    /* the attacker's screen never shows the normal users */
    int has_normal = 0;
    for (int i = 0; i < g.log_count && i < DEF_LOG; i++) {
        has_normal |= g.log[i].kind == DA_NORMAL;
    }
    for (int t = 0; t < 12 && !has_normal; t++) {
        defend_end_turn(&g);
        defend_human_attack(&g, 3, DA_FLOOD, ev);
        has_normal = ev[1].kind == DA_NORMAL && ev[1].turn == g.turn;
    }
    char view[MAX_FRAME];
    duel_attacker_view(&g, "khaled", "hello", view, sizeof view);
    CHECK(has_normal && strstr(view, "normal user") == NULL && strstr(view, "you attack khaled") != NULL,
          "the attacker's screen hides the normal users");

    static DefendGame c;
    defend_init(&c, 0);
    for (int i = 0; i < DEF_CRACK_GUESSES; i++) {
        defend_human_attack(&c, 1 + i % DEF_IPS, DA_GUESS, ev);
        defend_end_turn(&c);
    }
    CHECK(c.cracked == 1 && c.over == 1 && defend_winner(&c) == 0, "10 guesses that get through crack the password");

    TurnClock clock;
    CHECK(turnclock_init(&clock) == 0, "the turn clock starts");
    turnclock_start(&clock, 1);
    CHECK(turnclock_expired(&clock) == 0 && turnclock_left(&clock) == 1, "a new turn is not over yet");
    sleep_ms(1600);
    CHECK(turnclock_expired(&clock) == 1 && turnclock_left(&clock) == 0, "the clock thread ends the turn after 1 second");

    turnclock_start(&clock, 30);
    time_t t0 = time(NULL);
    turnclock_stop(&clock);
    CHECK(turnclock_expired(&clock) == 0 && time(NULL) - t0 <= 1, "stopping the clock wakes its thread at once");
    turnclock_destroy(&clock);
}

int main(void)
{
    test_hash();
    test_input_rules();
    test_userdb();
    test_access();
    test_window_and_kmp();
    test_detector();
    test_simulation();
    test_defend();
    test_duel();

    printf("\n%d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
