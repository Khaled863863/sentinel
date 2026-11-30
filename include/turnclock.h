#ifndef TURNCLOCK_H
#define TURNCLOCK_H

#include <pthread.h>

/*
 * Sprint 3: a turn clock that runs in its own thread.
 *
 * In the network duel every player has a time limit per turn. The clock thread
 * counts the seconds down while the game thread waits for the player's move.
 * Both threads read and write seconds_left and expired, so every access goes
 * through the mutex. The condition variable lets turnclock_stop wake the clock
 * thread at once instead of waiting for the current second to finish.
 */

typedef struct {
    pthread_mutex_t lock;
    pthread_cond_t wake;
    pthread_t thread;
    int started;        /* a clock thread exists and must be joined (only the game thread uses it) */
    int running;        /* protected by lock */
    int seconds_left;   /* protected by lock */
    int expired;        /* protected by lock: 1 once the time is up */
} TurnClock;

/* Returns 0 on success, -1 if the mutex or condition variable could not be created. */
int turnclock_init(TurnClock *c);

/* Stops the clock if it is running and frees the mutex and condition variable. */
void turnclock_destroy(TurnClock *c);

/* Starts counting down from seconds (stops an old count first). Returns 0 or -1. */
int turnclock_start(TurnClock *c, int seconds);

/* Stops the count and waits for the clock thread to finish (joins it). */
void turnclock_stop(TurnClock *c);

int turnclock_left(TurnClock *c);
int turnclock_expired(TurnClock *c);

#endif
