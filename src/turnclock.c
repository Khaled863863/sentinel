#include "turnclock.h"

#include <errno.h>
#include <time.h>

int turnclock_init(TurnClock *c)
{
    c->started = 0;
    c->running = 0;
    c->seconds_left = 0;
    c->expired = 0;
    if (pthread_mutex_init(&c->lock, NULL) != 0) {
        return -1;
    }
    if (pthread_cond_init(&c->wake, NULL) != 0) {
        pthread_mutex_destroy(&c->lock);
        return -1;
    }
    return 0;
}

void turnclock_destroy(TurnClock *c)
{
    turnclock_stop(c);
    pthread_cond_destroy(&c->wake);
    pthread_mutex_destroy(&c->lock);
}

/* The clock thread: takes one second off every second until the time is up or it is stopped. */
static void *clock_main(void *arg)
{
    TurnClock *c = arg;

    pthread_mutex_lock(&c->lock);
    while (c->running && c->seconds_left > 0) {
        struct timespec until;
        clock_gettime(CLOCK_REALTIME, &until);
        until.tv_sec += 1;

        /* Sleep one second, but wake up early if turnclock_stop signals us. */
        int rc = 0;
        while (c->running && rc != ETIMEDOUT) {
            rc = pthread_cond_timedwait(&c->wake, &c->lock, &until);
        }
        if (!c->running) {
            break;
        }
        c->seconds_left--;
    }
    if (c->running && c->seconds_left == 0) {
        c->expired = 1;
    }
    pthread_mutex_unlock(&c->lock);
    return NULL;
}

int turnclock_start(TurnClock *c, int seconds)
{
    turnclock_stop(c);

    pthread_mutex_lock(&c->lock);
    c->seconds_left = seconds > 0 ? seconds : 1;
    c->expired = 0;
    c->running = 1;
    pthread_mutex_unlock(&c->lock);

    if (pthread_create(&c->thread, NULL, clock_main, c) != 0) {
        pthread_mutex_lock(&c->lock);
        c->running = 0;
        pthread_mutex_unlock(&c->lock);
        return -1;
    }
    c->started = 1;
    return 0;
}

void turnclock_stop(TurnClock *c)
{
    pthread_mutex_lock(&c->lock);
    c->running = 0;
    pthread_cond_signal(&c->wake);
    pthread_mutex_unlock(&c->lock);

    if (c->started) {
        pthread_join(c->thread, NULL); /* wait for the clock thread to really finish */
        c->started = 0;
    }
}

int turnclock_left(TurnClock *c)
{
    pthread_mutex_lock(&c->lock);
    int left = c->seconds_left;
    pthread_mutex_unlock(&c->lock);
    return left;
}

int turnclock_expired(TurnClock *c)
{
    pthread_mutex_lock(&c->lock);
    int e = c->expired;
    pthread_mutex_unlock(&c->lock);
    return e;
}
