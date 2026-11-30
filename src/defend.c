#include "defend.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "attacker.h" /* COMMON_PASSWORDS */
#include "input.h"
#include "logger.h"
#include "ui.h"

/* ------------------------------------------------------------------
 * Small helpers
 * ---------------------------------------------------------------- */

static const char *const ATTACK_NAMES[] = {
    "password guess", "admin page", "request flood", "injection", "lying low", "normal user",
};

const char *defend_attack_name(DefAttack a)
{
    if ((int)a < 0 || a > DA_NORMAL) {
        return "?";
    }
    return ATTACK_NAMES[a];
}

/* "203.0.113.10" -> "203.0.113." */
static void range_of(const char *ip, char *out, size_t size)
{
    const char *dot = strrchr(ip, '.');
    size_t len = dot ? (size_t)(dot - ip) + 1 : strlen(ip);
    if (len >= size) {
        len = size - 1;
    }
    memcpy(out, ip, len);
    out[len] = '\0';
}

int defend_ip_blocked(const DefendGame *g, const char *ip, DefResult *why)
{
    for (int i = 0; i < DEF_MAX_IP_BLOCKS; i++) {
        if (g->blocks[i].turns_left > 0 && strcmp(g->blocks[i].ip, ip) == 0) {
            if (why != NULL) {
                *why = R_STOPPED_IP;
            }
            return 1;
        }
    }
    if (g->range_left > 0) {
        char r[DEF_IP_LEN];
        range_of(ip, r, sizeof r);
        if (strcmp(r, g->range) == 0) {
            if (why != NULL) {
                *why = R_STOPPED_RANGE;
            }
            return 1;
        }
    }
    return 0;
}

/* Remembers an IP for the player's "block an IP" list (most recent first). */
static void remember_ip(DefendGame *g, const char *ip)
{
    int found = -1;
    for (int i = 0; i < g->seen_count; i++) {
        if (strcmp(g->seen_ips[i], ip) == 0) {
            found = i;
            break;
        }
    }
    int hits = 1;
    if (found >= 0) {
        hits = g->seen_hits[found] + 1;
    } else {
        found = g->seen_count < DEF_SEEN ? g->seen_count++ : DEF_SEEN - 1;
    }
    /* move to the front */
    for (int i = found; i > 0; i--) {
        memcpy(g->seen_ips[i], g->seen_ips[i - 1], DEF_IP_LEN);
        g->seen_hits[i] = g->seen_hits[i - 1];
    }
    snprintf(g->seen_ips[0], DEF_IP_LEN, "%s", ip);
    g->seen_hits[0] = hits;
}

static void add_log(DefendGame *g, const DefEvent *e)
{
    g->log[g->log_count % DEF_LOG] = *e;
    g->log_count++;
}

/* ------------------------------------------------------------------
 * Game setup
 * ---------------------------------------------------------------- */

void defend_init(DefendGame *g, int smart_bot)
{
    static const char *const RANGES[] = { "203.0.113.", "198.51.100.", "192.0.2." };
    memset(g, 0, sizeof *g);
    g->turn = 1;
    g->bot.smart = smart_bot;
    for (int i = 0; i < DEF_IPS; i++) {
        snprintf(g->bot.ips[i], DEF_IP_LEN, "%s%d", RANGES[i % 3], 11 + i * 5);
    }
    g->bot.ip_now = rand() % DEF_IPS;
    g->bot.last_hit_ip = -1;
}

/* ------------------------------------------------------------------
 * The bot's strategy
 * ---------------------------------------------------------------- */

/* How many of the bot's IPs in this range it believes are blocked. */
static int burned_in_range(const DefBot *b, int ip)
{
    char r[DEF_IP_LEN], other[DEF_IP_LEN];
    int count = 0;
    range_of(b->ips[ip], r, sizeof r);
    for (int i = 0; i < DEF_IPS; i++) {
        range_of(b->ips[i], other, sizeof other);
        if (b->burned[i] > 0 && strcmp(r, other) == 0) {
            count++;
        }
    }
    return count;
}

/* Picks the IP to attack from. Returns -1 if every IP is believed blocked. O(DEF_IPS^2). */
static int choose_ip(DefBot *b)
{
    if (b->burned[b->ip_now] == 0) {
        return b->ip_now; /* keep a working IP */
    }
    int best = -1;
    int best_score = 1000;
    for (int i = 0; i < DEF_IPS; i++) {
        if (b->burned[i] > 0) {
            continue;
        }
        /* Simple bot: any free IP. Smart bot: prefer ranges the defender has not hit,
         * so a range block does not catch several of its IPs at once. */
        int score = b->smart ? burned_in_range(b, i) * 10 + rand() % 10 : rand() % 10;
        if (score < best_score) {
            best_score = score;
            best = i;
        }
    }
    return best;
}

/* Expected value of an attack type, for the smart bot. O(1). */
static double expected_value(const DefBot *b, DefAttack k)
{
    double p = (b->successes[k] + 1.0) / (b->attempts[k] + 2.0); /* learned success rate */
    if (b->avoid[k] > 0) {
        p = 0.05; /* its defense is probably still on */
    }
    double value = 1.0;
    if (k == DA_GUESS) {
        /* The closer it is to cracking the password, the more a guess is worth. */
        value += 2.0 * b->guesses / DEF_CRACK_GUESSES;
    }
    return p * value;
}

/* Chooses the next attack. O(DA_KINDS). */
static DefAttack choose_attack(DefBot *b)
{
    if (!b->smart) {
        return (DefAttack)(rand() % DA_KINDS); /* simple bot: random attack */
    }

    if (rand() % 100 < 10) {
        /* explore: a random attack among the ones not being avoided */
        int options[DA_KINDS], n = 0;
        for (int k = 0; k < DA_KINDS; k++) {
            if (b->avoid[k] == 0) {
                options[n++] = k;
            }
        }
        if (n > 0) {
            return (DefAttack)options[rand() % n];
        }
    }

    int best = 0;
    double best_value = -1.0;
    for (int k = 0; k < DA_KINDS; k++) {
        double v = expected_value(b, (DefAttack)k);
        if (v > best_value) {
            best_value = v;
            best = k;
        }
    }
    if (best_value < 0.10) {
        return DA_WAIT; /* nothing is worth it: lie low and let the defenses run out */
    }
    return (DefAttack)best;
}

/* What the bot learns from the result of its attack. */
static void bot_learn(DefBot *b, DefAttack k, DefResult r)
{
    switch (r) {
    case R_THROUGH:
        b->attempts[k]++;
        b->successes[k]++;
        b->last_hit_ip = b->ip_now;
        if (b->smart && b->blocks_after_hit > 0) {
            /* Hit and run: this defender blocks IPs right after a hit, so leave this IP
             * now instead of waiting to be blocked, and come back to it later. */
            b->burned[b->ip_now] = DEF_BOT_REST_TURNS;
        }
        break;
    case R_STOPPED_IP:
        b->burned[b->ip_now] = DEF_IP_BLOCK_TURNS;
        if (b->last_hit_ip == b->ip_now) {
            b->blocks_after_hit++; /* the defender blocks IPs right after they score */
        }
        break;
    case R_STOPPED_RANGE: {
        char r1[DEF_IP_LEN], r2[DEF_IP_LEN];
        range_of(b->ips[b->ip_now], r1, sizeof r1);
        for (int i = 0; i < DEF_IPS; i++) {
            range_of(b->ips[i], r2, sizeof r2);
            if (strcmp(r1, r2) == 0) {
                b->burned[i] = DEF_RANGE_BLOCK_TURNS;
            }
        }
        break;
    }
    case R_STOPPED_LOCK:
        b->attempts[k]++;
        if (b->smart) {
            b->avoid[DA_GUESS] = DEF_LOCK_TURNS;
        }
        break;
    case R_STOPPED_FILTER:
        b->attempts[k]++;
        if (b->smart) {
            b->avoid[DA_INJECTION] = DEF_FILTER_TURNS;
        }
        break;
    case R_STOPPED_RATE:
        b->attempts[k]++;
        if (b->smart) {
            b->avoid[DA_FLOOD] = DEF_RATE_TURNS;
        }
        break;
    default:
        break;
    }
}

/* ------------------------------------------------------------------
 * One turn
 * ---------------------------------------------------------------- */

static DefResult resolve(DefendGame *g, const char *ip, DefAttack k)
{
    DefResult why;
    if (defend_ip_blocked(g, ip, &why)) {
        return why;
    }
    switch (k) {
    case DA_GUESS:     return g->lock_left > 0 ? R_STOPPED_LOCK : R_THROUGH;
    case DA_FLOOD:     return g->rate_left > 0 ? R_STOPPED_RATE : R_THROUGH;
    case DA_INJECTION: return g->filter_left > 0 ? R_STOPPED_FILTER : R_THROUGH;
    default:           return R_THROUGH; /* admin page: only an IP or range block stops it */
    }
}

/* Plays one attack (from the bot or from a human attacker) and, sometimes, one
 * normal user action. learn = 1 lets the bot learn from the result. Returns the
 * number of events written to out. */
static int run_attack(DefendGame *g, int ip, DefAttack k, DefEvent out[2], int learn)
{
    static const char *const INJECTIONS[] = {
        "id=1' OR '1'='1", "q=1 UNION SELECT pass", "name=<script>", "file=../../etc/passwd",
    };
    static const char *const NORMAL_IPS[] = { "10.0.0.11", "10.0.0.12", "10.0.0.13" };
    static const char *const NORMAL_DETAILS[] = { "alice: GET /home", "bob: login", "carol: GET /reports" };
    int n = 0;

    DefBot *b = &g->bot;
    DefEvent *e = &out[n++];
    memset(e, 0, sizeof *e);
    e->turn = g->turn;

    if (ip >= 0) {
        b->ip_now = ip;
    }
    e->kind = k;
    snprintf(e->ip, DEF_IP_LEN, "%s", ip >= 0 ? b->ips[ip] : "-");

    if (k == DA_WAIT) {
        /* The attacker lay low for a turn: that counts for the defender. */
        e->result = R_WAITED;
        g->defender_points++;
        snprintf(e->detail, sizeof e->detail, "nothing (lying low)");
    } else {
        switch (k) {
        case DA_GUESS:
            snprintf(e->detail, sizeof e->detail, "admin / %s",
                     COMMON_PASSWORDS[b->next_guess % COMMON_PASSWORD_COUNT]);
            break;
        case DA_ADMIN_PAGE:
            snprintf(e->detail, sizeof e->detail, "GET /admin/users");
            break;
        case DA_FLOOD:
            snprintf(e->detail, sizeof e->detail, "200 requests in 1 second");
            break;
        default:
            snprintf(e->detail, sizeof e->detail, "%s", INJECTIONS[rand() % 4]);
            break;
        }

        e->result = resolve(g, e->ip, k);
        remember_ip(g, e->ip);

        if (e->result == R_THROUGH) {
            g->attacker_points++;
            if (k == DA_GUESS) {
                b->guesses++;
                if (b->guesses >= DEF_CRACK_GUESSES) {
                    g->cracked = 1;
                    g->over = 1;
                }
            }
        } else {
            g->defender_points++;
        }
        if (k == DA_GUESS && e->result != R_STOPPED_IP && e->result != R_STOPPED_RANGE) {
            b->next_guess++; /* this password has been tested: never try it again */
        }
        if (learn) {
            bot_learn(b, k, e->result);
        }
    }
    add_log(g, e);

    /* --- sometimes a normal user does something normal --- */
    if (!g->over && rand() % 100 < 35) {
        int u = rand() % 3;
        DefEvent *ne = &out[n++];
        memset(ne, 0, sizeof *ne);
        ne->turn = g->turn;
        ne->kind = DA_NORMAL;
        snprintf(ne->ip, DEF_IP_LEN, "%s", NORMAL_IPS[u]);
        snprintf(ne->detail, sizeof ne->detail, "%s", NORMAL_DETAILS[u]);
        if (defend_ip_blocked(g, ne->ip, NULL)) {
            ne->result = R_NORMAL_BLOCKED;
            g->false_blocks++;
            g->defender_points--; /* blocking real users has a cost */
        } else {
            ne->result = R_NORMAL_OK;
        }
        remember_ip(g, ne->ip);
        add_log(g, ne);
    }
    return n;
}

int defend_bot_turn(DefendGame *g, DefEvent out[2])
{
    if (g->over) {
        return 0;
    }
    int ip = choose_ip(&g->bot);
    DefAttack k = ip < 0 ? DA_WAIT : choose_attack(&g->bot);
    return run_attack(g, ip, k, out, 1);
}

int defend_human_attack(DefendGame *g, int ip_choice, DefAttack k, DefEvent out[2])
{
    if (g->over || ip_choice < 1 || ip_choice > DEF_IPS || (int)k < 0 || k > DA_WAIT) {
        return -1; /* not a valid move */
    }
    return run_attack(g, ip_choice - 1, k, out, 0);
}

int defend_apply(DefendGame *g, DefMove move, int ip_choice, char *msg, size_t msg_size)
{
    const char *ip = NULL;

    if (move == DM_BLOCK_IP || move == DM_BLOCK_RANGE) {
        if (ip_choice < 1 || ip_choice > g->seen_count) {
            snprintf(msg, msg_size, "Pick a number from the IP list.");
            return -1;
        }
        ip = g->seen_ips[ip_choice - 1];
    }

    switch (move) {
    case DM_BLOCK_IP: {
        int free_slot = -1;
        for (int i = 0; i < DEF_MAX_IP_BLOCKS; i++) {
            if (g->blocks[i].turns_left > 0 && strcmp(g->blocks[i].ip, ip) == 0) {
                snprintf(msg, msg_size, "%s is already blocked.", ip);
                return -1;
            }
            if (g->blocks[i].turns_left == 0 && free_slot < 0) {
                free_slot = i;
            }
        }
        if (free_slot < 0) {
            snprintf(msg, msg_size, "All %d block slots are in use. Wait for one to expire.", DEF_MAX_IP_BLOCKS);
            return -1;
        }
        snprintf(g->blocks[free_slot].ip, DEF_IP_LEN, "%s", ip);
        g->blocks[free_slot].turns_left = DEF_IP_BLOCK_TURNS;
        snprintf(msg, msg_size, "Blocked %s for %d turns.", ip, DEF_IP_BLOCK_TURNS);
        return 0;
    }
    case DM_BLOCK_RANGE:
        if (g->range_left > 0) {
            snprintf(msg, msg_size, "A range is already blocked (%s*).", g->range);
            return -1;
        }
        range_of(ip, g->range, sizeof g->range);
        g->range_left = DEF_RANGE_BLOCK_TURNS;
        snprintf(msg, msg_size, "Blocked the whole range %s* for %d turns.", g->range, DEF_RANGE_BLOCK_TURNS);
        return 0;
    case DM_LOCK_ADMIN:
        if (g->lock_cool > 0) {
            snprintf(msg, msg_size, "The admin lock is cooling down (%d turns).", g->lock_cool);
            return -1;
        }
        g->lock_left = DEF_LOCK_TURNS;
        g->lock_cool = DEF_LOCK_COOLDOWN;
        snprintf(msg, msg_size, "Admin account locked for %d turns.", DEF_LOCK_TURNS);
        return 0;
    case DM_FILTER:
        if (g->filter_cool > 0) {
            snprintf(msg, msg_size, "The injection filter is cooling down (%d turns).", g->filter_cool);
            return -1;
        }
        g->filter_left = DEF_FILTER_TURNS;
        g->filter_cool = DEF_FILTER_COOLDOWN;
        snprintf(msg, msg_size, "Injection filter on for %d turns.", DEF_FILTER_TURNS);
        return 0;
    case DM_RATE_LIMIT:
        if (g->rate_cool > 0) {
            snprintf(msg, msg_size, "The rate limit is cooling down (%d turns).", g->rate_cool);
            return -1;
        }
        g->rate_left = DEF_RATE_TURNS;
        g->rate_cool = DEF_RATE_COOLDOWN;
        snprintf(msg, msg_size, "Rate limit on for %d turns.", DEF_RATE_TURNS);
        return 0;
    case DM_WATCH:
        snprintf(msg, msg_size, "You watched and did nothing.");
        return 0;
    case DM_GIVE_UP:
        g->over = 1;
        snprintf(msg, msg_size, "You gave up.");
        return 0;
    }
    snprintf(msg, msg_size, "Unknown move.");
    return -1;
}

static void count_down(int *v)
{
    if (*v > 0) {
        (*v)--;
    }
}

void defend_end_turn(DefendGame *g)
{
    for (int i = 0; i < DEF_MAX_IP_BLOCKS; i++) {
        count_down(&g->blocks[i].turns_left);
    }
    count_down(&g->range_left);
    count_down(&g->lock_left);
    count_down(&g->lock_cool);
    count_down(&g->filter_left);
    count_down(&g->filter_cool);
    count_down(&g->rate_left);
    count_down(&g->rate_cool);
    for (int i = 0; i < DEF_IPS; i++) {
        count_down(&g->bot.burned[i]);
    }
    for (int k = 0; k < DA_KINDS; k++) {
        count_down(&g->bot.avoid[k]);
    }
    g->turn++;
    if (g->turn > DEF_TURNS) {
        g->over = 1;
    }
}

int defend_winner(const DefendGame *g)
{
    if (g->cracked) {
        return 0;
    }
    /* A tie goes to the defender: the system survived until the end. */
    return g->defender_points >= g->attacker_points ? 1 : 0;
}

void defend_print_moves(void)
{
    printf("1. Block an IP           (%d slots, %d turns)\n", DEF_MAX_IP_BLOCKS, DEF_IP_BLOCK_TURNS);
    printf("2. Block an IP range     (one at a time, %d turns)\n", DEF_RANGE_BLOCK_TURNS);
    printf("3. Lock the admin account (%d turns)\n", DEF_LOCK_TURNS);
    printf("4. Injection filter       (%d turns)\n", DEF_FILTER_TURNS);
    printf("5. Rate limit             (%d turns)\n", DEF_RATE_TURNS);
    printf("6. Watch (do nothing)\n");
    printf("0. Give up\n");
}

/* ------------------------------------------------------------------
 * The interactive game
 * ---------------------------------------------------------------- */

const char *defend_result_text(DefResult r)
{
    switch (r) {
    case R_THROUGH:         return "GOT THROUGH";
    case R_STOPPED_IP:      return "stopped (IP blocked)";
    case R_STOPPED_RANGE:   return "stopped (range blocked)";
    case R_STOPPED_LOCK:    return "stopped (admin locked)";
    case R_STOPPED_FILTER:  return "stopped (filter)";
    case R_STOPPED_RATE:    return "stopped (rate limit)";
    case R_WAITED:          return "scared off (+1 you)";
    case R_NORMAL_OK:       return "ok";
    case R_NORMAL_BLOCKED:  return "BLOCKED A REAL USER (-1)";
    }
    return "?";
}

const char *defend_result_color(DefResult r)
{
    switch (r) {
    case R_THROUGH:
    case R_NORMAL_BLOCKED:  return CLR_RED;
    case R_NORMAL_OK:       return CLR_GRAY;
    default:                return CLR_GREEN;
    }
}

static void draw_status(const char *name, int left, int cool)
{
    if (left > 0) {
        printf(CLR_GREEN "%s: ON (%d)" CLR_RESET "   ", name, left);
    } else if (cool > 0) {
        printf(CLR_GRAY "%s: cooling (%d)" CLR_RESET "   ", name, cool);
    } else {
        printf("%s: ready   ", name);
    }
}

void defend_draw_board(const DefendGame *g, const char *message)
{
    ui_clear();
    /* After the last turn the counter is already one past the end, so show at most DEF_TURNS. */
    int shown_turn = g->turn > DEF_TURNS ? DEF_TURNS : g->turn;
    if (g->opponent[0] != '\0') {
        printf(CLR_BOLD "NETWORK DUEL" CLR_RESET "   you defend against %s   turn %d / %d\n",
               g->opponent, shown_turn, DEF_TURNS);
    } else {
        printf(CLR_BOLD "DEFEND SENTINEL" CLR_RESET "   %s bot   turn %d / %d\n",
               g->bot.smart ? "Hard" : "Easy", shown_turn, DEF_TURNS);
    }
    ui_separator();
    printf(CLR_BOLD "You: " CLR_GREEN "%-3d" CLR_RESET CLR_BOLD "   %s: " CLR_RED "%-3d" CLR_RESET
           "   Admin password: %d/%d guesses got through\n",
           g->defender_points, g->opponent[0] != '\0' ? g->opponent : "Attacker bot", g->attacker_points,
           g->bot.guesses, DEF_CRACK_GUESSES);

    printf("Blocked IPs: ");
    int any = 0;
    for (int i = 0; i < DEF_MAX_IP_BLOCKS; i++) {
        if (g->blocks[i].turns_left > 0) {
            printf(CLR_GREEN "%s (%d)" CLR_RESET "  ", g->blocks[i].ip, g->blocks[i].turns_left);
            any = 1;
        }
    }
    if (g->range_left > 0) {
        printf(CLR_GREEN "%s* (%d)" CLR_RESET, g->range, g->range_left);
        any = 1;
    }
    printf("%s\n", any ? "" : CLR_GRAY "none" CLR_RESET);
    draw_status("Admin lock", g->lock_left, g->lock_cool);
    draw_status("Filter", g->filter_left, g->filter_cool);
    draw_status("Rate limit", g->rate_left, g->rate_cool);
    printf("\n");
    ui_separator();

    int start = g->log_count > DEF_LOG ? g->log_count - DEF_LOG : 0;
    for (int i = start; i < g->log_count; i++) {
        const DefEvent *e = &g->log[i % DEF_LOG];
        printf("%s[%2d] %-14s %-15s %-28.28s %s" CLR_RESET "\n", defend_result_color(e->result), e->turn, e->ip,
               defend_attack_name(e->kind), e->detail, defend_result_text(e->result));
    }
    ui_separator();

    printf("IPs seen:  ");
    for (int i = 0; i < g->seen_count; i++) {
        printf("%d) %s x%d   ", i + 1, g->seen_ips[i], g->seen_hits[i]);
        if (i % 4 == 3) {
            printf("\n           ");
        }
    }
    printf("\n");
    ui_separator();
    if (message[0] != '\0') {
        printf("%s\n", message);
    }
}

void defend_play(void)
{
    static DefendGame game;
    DefendGame *g = &game;
    char message[200] = "The bot is attacking. Watch the events and choose your defenses.";
    DefEvent events[2];

    const char *seed_text = getenv("SENTINEL_SEED");
    srand(seed_text ? (unsigned)strtoul(seed_text, NULL, 10) : (unsigned)time(NULL));

    ui_clear();
    printf(CLR_BOLD "DEFEND SENTINEL" CLR_RESET "\n");
    ui_separator();
    printf("1. Easy: a simple bot that attacks at random\n");
    printf("2. Hard: a bot that learns and reads your defenses\n");
    int level;
    if (read_int("Choose the bot: ", 1, 2, &level) < 0) {
        return;
    }
    defend_init(g, level == 2);

    while (!g->over) {
        defend_bot_turn(g, events);
        if (g->over) {
            break;
        }

        for (;;) {
            defend_draw_board(g, message);
            defend_print_moves();

            int move, ip_choice = 0;
            if (read_int("Your move: ", 0, 6, &move) < 0) {
                g->over = 1;
                break;
            }
            if ((move == DM_BLOCK_IP || move == DM_BLOCK_RANGE) &&
                read_int("Which IP (number from the list): ", 1, g->seen_count > 0 ? g->seen_count : 1, &ip_choice) < 0) {
                g->over = 1;
                break;
            }
            char result[160];
            if (defend_apply(g, (DefMove)move, ip_choice, result, sizeof result) == 0) {
                snprintf(message, sizeof message, CLR_CYAN "%s" CLR_RESET, result);
                break;
            }
            snprintf(message, sizeof message, CLR_YELLOW "%s Choose another move." CLR_RESET, result);
        }
        if (!g->over) {
            defend_end_turn(g);
        }
    }

    defend_draw_board(g, "");
    printf(CLR_BOLD "GAME OVER" CLR_RESET "\n");
    printf("Your score: %d   Attacker bot: %d   Real users blocked by mistake: %d\n",
           g->defender_points, g->attacker_points, g->false_blocks);
    int w = defend_winner(g);
    if (g->cracked) {
        printf(CLR_RED CLR_BOLD "The bot cracked the admin password. The attacker wins." CLR_RESET "\n");
    } else if (w == 1) {
        printf(CLR_GREEN CLR_BOLD "You defended Sentinel. You win! (a tie counts as a win for the defender)" CLR_RESET "\n");
    } else {
        printf(CLR_RED CLR_BOLD "More attacks got through than you stopped. The attacker wins." CLR_RESET "\n");
    }
    log_event(LOG_INFO, NULL, "defend game (%s bot): player %d, bot %d, cracked=%d, false blocks %d",
              g->bot.smart ? "hard" : "easy", g->defender_points, g->attacker_points, g->cracked, g->false_blocks);
}
