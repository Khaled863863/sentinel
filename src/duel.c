#include "duel.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "input.h"
#include "logger.h"
#include "net.h"
#include "turnclock.h"
#include "ui.h"

#define LINE "----------------------------------------------------------------------\n"

/* ------------------------------------------------------------------
 * Small helpers (no network, so they can be unit tested)
 * ---------------------------------------------------------------- */

int duel_parse_move(const char *msg, int turn, int *ip, DefAttack *kind)
{
    int t, i, a;
    char extra;
    if (msg == NULL || sscanf(msg, "MOVE %d %d %d %c", &t, &i, &a, &extra) != 3) {
        return -1;
    }
    if (t != turn) {
        return -2; /* a move for an old turn that arrived after the time was up */
    }
    if (i < 1 || i > DEF_IPS || a < 1 || a > DA_KINDS + 1) {
        return -1;
    }
    *ip = i;
    *kind = (DefAttack)(a - 1); /* 1..4 are the attacks, 5 is lying low (DA_WAIT) */
    return 0;
}

/* Appends formatted text to buf without ever writing past its end. */
static void add(char *buf, size_t size, const char *fmt, ...)
{
    size_t used = strlen(buf);
    if (used + 1 >= size) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf + used, size - used, fmt, ap);
    va_end(ap);
}

void duel_attacker_view(const DefendGame *g, const char *defender, const char *message, char *buf, size_t size)
{
    int shown_turn = g->turn > DEF_TURNS ? DEF_TURNS : g->turn;
    buf[0] = '\0';
    add(buf, size, CLR_BOLD "NETWORK DUEL" CLR_RESET "   you attack %s   turn %d / %d\n", defender, shown_turn, DEF_TURNS);
    add(buf, size, LINE);
    add(buf, size, CLR_BOLD "You: " CLR_RED "%-3d" CLR_RESET CLR_BOLD "   %s: " CLR_GREEN "%-3d" CLR_RESET
        "   Admin password: %d/%d guesses got through\n",
        g->attacker_points, defender, g->defender_points, g->bot.guesses, DEF_CRACK_GUESSES);
    add(buf, size, LINE);

    /* Only the attacker's own events: an attacker cannot see the normal users. */
    add(buf, size, "Your last attacks:\n");
    int shown = 0;
    for (int i = g->log_count - 1; i >= 0 && i >= g->log_count - DEF_LOG && shown < 6; i--) {
        if (g->log[i % DEF_LOG].kind != DA_NORMAL) {
            shown++;
        }
    }
    if (shown == 0) {
        add(buf, size, CLR_GRAY "  none yet" CLR_RESET "\n");
    }
    int skip = 0, start = g->log_count > DEF_LOG ? g->log_count - DEF_LOG : 0;
    int total = 0;
    for (int i = start; i < g->log_count; i++) {
        if (g->log[i % DEF_LOG].kind != DA_NORMAL) {
            total++;
        }
    }
    skip = total - shown;
    for (int i = start; i < g->log_count; i++) {
        const DefEvent *e = &g->log[i % DEF_LOG];
        if (e->kind == DA_NORMAL) {
            continue;
        }
        if (skip > 0) {
            skip--;
            continue;
        }
        /* From the attacker's side, "stopped" is bad news and "got through" is good news. */
        const char *color = e->result == R_THROUGH ? CLR_GREEN : (e->result == R_WAITED ? CLR_GRAY : CLR_RED);
        add(buf, size, "%s[%2d] %-14s %-15s %-26.26s %s" CLR_RESET "\n", color, e->turn, e->ip,
            defend_attack_name(e->kind), e->detail, defend_result_text(e->result));
    }
    add(buf, size, LINE);

    add(buf, size, "Your IPs:  ");
    for (int i = 0; i < DEF_IPS; i++) {
        add(buf, size, "%d) %-15s", i + 1, g->bot.ips[i]);
        if (i % 3 == 2 && i + 1 < DEF_IPS) {
            add(buf, size, "\n           ");
        }
    }
    add(buf, size, "\nAttacks:   1) password guess  2) admin page  3) request flood\n"
                   "           4) injection       5) lie low (+1 for the defender)\n");
    add(buf, size, LINE);
    if (message != NULL && message[0] != '\0') {
        add(buf, size, "%s\n", message);
    }
}

/* Prints prompt and waits for a number between min and max, but gives up when the
 * clock runs out (-2) or when sock has a message to read (-3). Returns 1 with *out set,
 * or -1 at the end of input. clock and sock are optional (NULL / -1). */
static int timed_read_int(const char *prompt, int min, int max, int *out, TurnClock *clock, int sock)
{
    printf("%s", prompt);
    fflush(stdout);
    for (;;) {
        struct pollfd p[2] = { { 0, POLLIN, 0 }, { sock, POLLIN, 0 } };
        int r = poll(p, sock >= 0 ? 2 : 1, 200);
        if (r < 0 && errno != EINTR) {
            return -1;
        }
        if (clock != NULL && turnclock_expired(clock)) {
            printf("\n");
            return -2;
        }
        if (r <= 0) {
            continue;
        }
        if (sock >= 0 && p[1].revents != 0) {
            printf("\n");
            return -3;
        }
        if (p[0].revents != 0) {
            char line[32];
            if (read_line(line, sizeof line) < 0) {
                return -1;
            }
            char *end;
            long v = strtol(line, &end, 10);
            if (end != line && *end == '\0' && v >= min && v <= max) {
                *out = (int)v;
                return 1;
            }
            printf("Please enter a number from %d to %d: ", min, max);
            fflush(stdout);
        }
    }
}

static void copy_name(char *dst, const char *src, const char *fallback)
{
    snprintf(dst, DUEL_NAME_LEN, "%s", (src != NULL && is_valid_username(src)) ? src : fallback);
}

/* ------------------------------------------------------------------
 * Host: the defender (VM 1)
 * ---------------------------------------------------------------- */

static int listen_on(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((unsigned short)port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) < 0 || listen(fd, 1) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Waits for the attacker to connect. On a terminal, pressing Enter cancels. */
static int wait_for_attacker(int lfd)
{
    int watch_keyboard = isatty(0);
    for (;;) {
        struct pollfd p[2] = { { lfd, POLLIN, 0 }, { 0, POLLIN, 0 } };
        int r = poll(p, watch_keyboard ? 2 : 1, -1);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (p[0].revents != 0) {
            return accept(lfd, NULL, NULL);
        }
        if (watch_keyboard && p[1].revents != 0) {
            char line[8];
            read_line(line, sizeof line);
            return -1; /* the host cancelled */
        }
    }
}

static int send_screen(int fd, const DefendGame *g, const char *defender, const char *message)
{
    static char view[MAX_FRAME - 16];
    char frame[MAX_FRAME + 1];
    duel_attacker_view(g, defender, message, view, sizeof view);
    snprintf(frame, sizeof frame, "SCREEN\n%s", view);
    return send_frame(fd, frame, net_key());
}

static void result_lines(const DefendGame *g, const char *defender, const char *attacker,
                         int attacker_left, int gave_up, char *buf, size_t size)
{
    buf[0] = '\0';
    add(buf, size, CLR_BOLD "GAME OVER" CLR_RESET "\n");
    add(buf, size, "%s (defender): %d   %s (attacker): %d   Real users blocked by mistake: %d\n",
        defender, g->defender_points, attacker, g->attacker_points, g->false_blocks);
    if (attacker_left) {
        add(buf, size, CLR_GREEN CLR_BOLD "%s left the game. %s wins." CLR_RESET "\n", attacker, defender);
    } else if (gave_up) {
        add(buf, size, CLR_RED CLR_BOLD "%s gave up. %s wins." CLR_RESET "\n", defender, attacker);
    } else if (g->cracked) {
        add(buf, size, CLR_RED CLR_BOLD "%s cracked the admin password. The attacker wins." CLR_RESET "\n", attacker);
    } else if (defend_winner(g)) {
        add(buf, size, CLR_GREEN CLR_BOLD "%s defended Sentinel and wins (a tie counts for the defender)." CLR_RESET "\n",
            defender);
    } else {
        add(buf, size, CLR_RED CLR_BOLD "More attacks got through than were stopped. %s wins." CLR_RESET "\n", attacker);
    }
}

/* The attacker's half of a turn. Returns 1 if a move was played (or the time ran out),
 * 0 if the attacker left the game. */
static int attacker_phase(int fd, DefendGame *g, const char *defender, TurnClock *clock, int seconds)
{
    const char *key = net_key();
    char msg[MAX_FRAME + 1];
    DefEvent events[2];

    snprintf(msg, sizeof msg, "Your move. You have %d seconds.", seconds);
    if (send_screen(fd, g, defender, msg) != 0) {
        return 0;
    }
    snprintf(msg, sizeof msg, "ASK %d %d", g->turn, seconds);
    if (send_frame(fd, msg, key) != 0) {
        return 0;
    }

    char wait_msg[120];
    snprintf(wait_msg, sizeof wait_msg, CLR_CYAN "Waiting for %s to attack (%d seconds)..." CLR_RESET,
             g->opponent, seconds);
    defend_draw_board(g, wait_msg);
    fflush(stdout);

    turnclock_start(clock, seconds);
    int played = 0;
    while (!played) {
        struct pollfd p = { fd, POLLIN, 0 };
        int r = poll(&p, 1, 200);
        if (r < 0 && errno != EINTR) {
            break;
        }
        if (r > 0) {
            if (recv_frame(fd, msg, sizeof msg, key) <= 0) {
                break; /* the attacker closed the connection */
            }
            int ip;
            DefAttack kind;
            int pr = duel_parse_move(msg, g->turn, &ip, &kind);
            if (pr == -2) {
                continue; /* a late move from an old turn: ignore it */
            }
            if (pr == 0 && defend_human_attack(g, ip, kind, events) >= 0) {
                played = 1;
                break;
            }
            snprintf(msg, sizeof msg, "ERR That move is not valid. Try again.");
            send_frame(fd, msg, key);
            snprintf(msg, sizeof msg, "ASK %d %d", g->turn, turnclock_left(clock));
            send_frame(fd, msg, key);
            continue;
        }
        if (turnclock_expired(clock)) {
            /* Too slow: the turn counts as lying low (+1 for the defender). */
            defend_human_attack(g, g->bot.ip_now + 1, DA_WAIT, events);
            send_frame(fd, "TIMEOUT", key);
            played = 1;
        }
    }
    turnclock_stop(clock);
    return played;
}

/* The defender's half of a turn. Returns 0 if the defender gave up. */
static int defender_phase(int fd, DefendGame *g, const char *defender, TurnClock *clock, int seconds, char *message,
                          size_t message_size)
{
    char wait_msg[120];
    snprintf(wait_msg, sizeof wait_msg, "Waiting for %s to defend...", defender);
    send_screen(fd, g, defender, wait_msg);

    turnclock_start(clock, seconds);
    int keep_playing = 1;
    for (;;) {
        char text[300];
        snprintf(text, sizeof text, "%s\n" CLR_YELLOW "You have %d seconds for this move." CLR_RESET, message,
                 turnclock_left(clock));
        defend_draw_board(g, text);
        defend_print_moves();

        int move, ip_choice = 0;
        int r = timed_read_int("Your move: ", 0, 6, &move, clock, -1);
        if (r == 1 && (move == DM_BLOCK_IP || move == DM_BLOCK_RANGE)) {
            r = timed_read_int("Which IP (number from the list): ", 1, g->seen_count > 0 ? g->seen_count : 1,
                               &ip_choice, clock, -1);
        }
        if (r == -2) {
            snprintf(message, message_size, CLR_YELLOW "Time is up: you lost your move." CLR_RESET);
            break;
        }
        if (r < 0) {
            move = DM_GIVE_UP; /* end of input */
        }
        char result[160];
        if (defend_apply(g, (DefMove)move, ip_choice, result, sizeof result) == 0) {
            snprintf(message, message_size, CLR_CYAN "%s" CLR_RESET, result);
            keep_playing = move != DM_GIVE_UP;
            break;
        }
        snprintf(message, message_size, CLR_YELLOW "%s Choose another move." CLR_RESET, result);
    }
    turnclock_stop(clock);
    return keep_playing;
}

int duel_host(const char *my_name, int port, int seconds)
{
    const char *key = net_key();
    char me[DUEL_NAME_LEN], msg[MAX_FRAME + 1];
    copy_name(me, my_name, "defender");

    void (*old_pipe)(int) = signal(SIGPIPE, SIG_IGN); /* a lost connection must not kill the game */
    const char *seed_text = getenv("SENTINEL_SEED");
    srand(seed_text ? (unsigned)strtoul(seed_text, NULL, 10) : (unsigned)time(NULL));

    int lfd = listen_on(port);
    if (lfd < 0) {
        printf(CLR_RED "Could not open port %d." CLR_RESET "\n", port);
        signal(SIGPIPE, old_pipe);
        return -1;
    }
    ui_clear();
    printf(CLR_BOLD "NETWORK DUEL" CLR_RESET "   you defend\n");
    ui_separator();
    printf("Waiting for the attacker to join on port %d.\n", port);
    printf("On the other VM: Attack simulation > 6. Network duel: join.\n");
    if (isatty(0)) {
        printf(CLR_GRAY "Press Enter to cancel." CLR_RESET "\n");
    }
    fflush(stdout);

    int fd = wait_for_attacker(lfd);
    close(lfd);
    if (fd < 0) {
        printf("Cancelled.\n");
        signal(SIGPIPE, old_pipe);
        return -1;
    }

    static DefendGame game;
    DefendGame *g = &game;
    defend_init(g, 0);
    if (recv_frame(fd, msg, sizeof msg, key) <= 0 || strncmp(msg, "HELLO ", 6) != 0) {
        printf(CLR_RED "The other side is not a Sentinel attacker." CLR_RESET "\n");
        close(fd);
        signal(SIGPIPE, old_pipe);
        return -1;
    }
    copy_name(g->opponent, msg + 6, "attacker");
    snprintf(msg, sizeof msg, "WELCOME %s", me);
    send_frame(fd, msg, key);
    log_event(LOG_INFO, me, "network duel started: %s attacks", g->opponent);

    TurnClock clock;
    if (turnclock_init(&clock) != 0) {
        close(fd);
        signal(SIGPIPE, old_pipe);
        return -1;
    }

    char message[200];
    snprintf(message, sizeof message, "%s is attacking. Watch the events and choose your defenses.", g->opponent);
    int attacker_left = 0, gave_up = 0;
    while (!g->over) {
        if (!attacker_phase(fd, g, me, &clock, seconds)) {
            attacker_left = 1;
            g->over = 1;
            break;
        }
        if (g->over) {
            break; /* the password was cracked */
        }
        if (!defender_phase(fd, g, me, &clock, seconds, message, sizeof message)) {
            gave_up = 1;
            break;
        }
        defend_end_turn(g);
    }
    turnclock_destroy(&clock);

    char result[600];
    result_lines(g, me, g->opponent, attacker_left, gave_up, result, sizeof result);
    defend_draw_board(g, "");
    printf("%s", result);
    if (!attacker_left) {
        static char view[MAX_FRAME - 700];
        duel_attacker_view(g, me, "", view, sizeof view);
        snprintf(msg, sizeof msg, "OVER\n%s%s", view, result);
        send_frame(fd, msg, key);
    }
    log_event(LOG_INFO, me, "network duel against %s: defender %d, attacker %d, cracked=%d, left=%d, gave up=%d",
              g->opponent, g->defender_points, g->attacker_points, g->cracked, attacker_left, gave_up);
    close(fd);
    signal(SIGPIPE, old_pipe);
    return 0;
}

/* ------------------------------------------------------------------
 * Join: the attacker (VM 2)
 * ---------------------------------------------------------------- */

static int connect_to(const char *host, int port)
{
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
        return -2;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    if (connect(fd, (struct sockaddr *)&addr, sizeof addr) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Asks for the attacker's move. Returns 1 if a move was sent, 0 if a message from
 * the host arrived first (it must be read), -1 if the input ended. */
static int ask_move(int fd, int turn)
{
    int ip, attack;
    int r = timed_read_int("Attack from which IP (1-9): ", 1, DEF_IPS, &ip, NULL, fd);
    if (r == 1) {
        r = timed_read_int("Which attack (1-5): ", 1, DA_KINDS + 1, &attack, NULL, fd);
    }
    if (r == -3) {
        return 0;
    }
    if (r < 0) {
        return -1;
    }
    char msg[64];
    snprintf(msg, sizeof msg, "MOVE %d %d %d", turn, ip, attack);
    return send_frame(fd, msg, net_key()) == 0 ? 1 : -1;
}

int duel_join(const char *my_name, const char *host, int port)
{
    const char *key = net_key();
    char me[DUEL_NAME_LEN], msg[MAX_FRAME + 1];
    copy_name(me, my_name, "attacker");

    void (*old_pipe)(int) = signal(SIGPIPE, SIG_IGN);
    int fd = connect_to(host, port);
    if (fd == -2) {
        printf(CLR_RED "%s is not a valid IP address." CLR_RESET "\n", host);
    } else if (fd < 0) {
        printf(CLR_RED "Could not connect to %s:%d. Is the host waiting?" CLR_RESET "\n", host, port);
    }
    if (fd < 0) {
        signal(SIGPIPE, old_pipe);
        return -1;
    }

    snprintf(msg, sizeof msg, "HELLO %s", me);
    send_frame(fd, msg, key);
    if (recv_frame(fd, msg, sizeof msg, key) <= 0 || strncmp(msg, "WELCOME ", 8) != 0) {
        printf(CLR_RED "The host did not answer." CLR_RESET "\n");
        close(fd);
        signal(SIGPIPE, old_pipe);
        return -1;
    }
    log_event(LOG_INFO, me, "joined a network duel at %s against %s", host, msg + 8);

    int status = -1;
    for (;;) {
        int len = recv_frame(fd, msg, sizeof msg, key);
        if (len <= 0) {
            printf(CLR_RED "\nThe connection to the host was lost." CLR_RESET "\n");
            break;
        }
        if (strncmp(msg, "SCREEN\n", 7) == 0) {
            ui_clear();
            printf("%s", msg + 7);
        } else if (strncmp(msg, "ASK ", 4) == 0) {
            int turn = atoi(msg + 4);
            if (ask_move(fd, turn) < 0) {
                break; /* end of input: leave the game */
            }
        } else if (strncmp(msg, "ERR ", 4) == 0) {
            printf(CLR_YELLOW "%s" CLR_RESET "\n", msg + 4);
        } else if (strcmp(msg, "TIMEOUT") == 0) {
            printf(CLR_YELLOW "Time is up: this turn counts as lying low." CLR_RESET "\n");
        } else if (strncmp(msg, "OVER\n", 5) == 0) {
            ui_clear();
            printf("%s", msg + 5);
            status = 0;
            break;
        }
        fflush(stdout);
    }
    close(fd);
    signal(SIGPIPE, old_pipe);
    return status;
}
