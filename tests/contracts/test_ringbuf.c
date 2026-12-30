#include "ringbuf.h"

#include <stdio.h>

static int g_passed = 0;
static int g_total = 0;

static void check(int cond, const char *name) {
    g_total++;
    if (cond) {
        g_passed++;
    } else {
        printf("FAIL: %s\n", name);
    }
}

static void test_init_and_null_guards(void) {
    ringbuf_t rb;
    uint8_t storage[4];
    uint8_t out = 0U;

    check(!ringbuf_init(NULL, storage, 4U), "init_null_rb");
    check(!ringbuf_init(&rb, NULL, 4U), "init_null_storage");
    check(!ringbuf_init(&rb, storage, 0U), "init_zero_capacity");
    check(ringbuf_init(&rb, storage, 4U), "init_valid");
    check(ringbuf_is_empty(&rb), "init_is_empty");
    check(!ringbuf_is_full(&rb), "init_not_full");
    check(!ringbuf_pop(&rb, &out), "pop_empty");
}

static void test_fifo_and_wraparound(void) {
    ringbuf_t rb;
    uint8_t storage[3];
    uint8_t out = 0U;

    check(ringbuf_init(&rb, storage, 3U), "fifo_init");
    check(ringbuf_push(&rb, 0x11U), "push_1");
    check(ringbuf_push(&rb, 0x22U), "push_2");
    check(ringbuf_push(&rb, 0x33U), "push_3");
    check(ringbuf_is_full(&rb), "is_full");
    check(!ringbuf_push(&rb, 0x44U), "push_overflow_rejected");

    check(ringbuf_pop(&rb, &out) && out == 0x11U, "pop_1");
    check(ringbuf_pop(&rb, &out) && out == 0x22U, "pop_2");
    check(ringbuf_push(&rb, 0x44U), "push_wrap_1");
    check(ringbuf_push(&rb, 0x55U), "push_wrap_2");
    check(ringbuf_count(&rb) == 3U, "count_after_wrap");

    check(ringbuf_pop(&rb, &out) && out == 0x33U, "pop_wrap_33");
    check(ringbuf_pop(&rb, &out) && out == 0x44U, "pop_wrap_44");
    check(ringbuf_pop(&rb, &out) && out == 0x55U, "pop_wrap_55");
    check(ringbuf_is_empty(&rb), "empty_after_drain");
}

int main(void) {
    test_init_and_null_guards();
    test_fifo_and_wraparound();
    printf("PASSED: %d/%d\n", g_passed, g_total);
    return (g_passed == g_total) ? 0 : 1;
}
