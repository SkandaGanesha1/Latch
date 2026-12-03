/* Exercise the actual static actuator publication helpers from latchd. */
#define main latchd_embedded_main
#include "latchd.c"
#undef main
#include <pthread.h>
#include <stdio.h>

_Static_assert(_Generic(&((latch_actuator_target_slot_t *)0)->theta_mrad,
                        _Atomic int32_t *: 1, default: 0),
               "the shared actuator target must be atomic");

static latch_simplex_state_t test_state;
static _Atomic int finished;
static _Atomic int failed;
static void *producer(void *arg) {
    (void)arg;
    for (int32_t i = 1; i <= 200000; ++i) latch_actuator_publish_target(&test_state, i);
    atomic_store(&finished, 1);
    return NULL;
}
static void *consumer(void *arg) {
    (void)arg;
    uint64_t seq = 0;
    int32_t theta = 0, last = 0;
    while (!atomic_load(&finished)) {
        if (latch_actuator_read_target(&test_state.actuator_io, &seq, &theta)) {
            if (theta < last || theta < 1 || theta > 200000) atomic_store(&failed, 1);
            last = theta;
        }
    }
    while (latch_actuator_read_target(&test_state.actuator_io, &seq, &theta)) {
        if (theta < last || theta > 200000) atomic_store(&failed, 1);
        last = theta;
    }
    if (last != 200000) atomic_store(&failed, 1);
    return NULL;
}
int main(void) {
    pthread_t a, b;
    if (!atomic_is_lock_free(&test_state.actuator_io.theta_mrad) ||
        !atomic_is_lock_free(&test_state.actuator_io.gen)) return 2;
    if (pthread_create(&a, NULL, producer, NULL) || pthread_create(&b, NULL, consumer, NULL)) return 2;
    pthread_join(a, NULL); pthread_join(b, NULL);
    if (atomic_load(&failed)) { fputs("actuator handoff failed\n", stderr); return 1; }
    puts("actuator handoff stress passed; host atomics lock-free");
    return 0;
}
