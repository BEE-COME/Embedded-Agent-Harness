#include "ringbuf.h"

#include <stddef.h>
#include <stdint.h>

bool ringbuf_init(ringbuf_t *rb, uint8_t *storage, size_t capacity) {
    if (rb == NULL || storage == NULL || capacity == 0U) {
        return false;
    }
    rb->buf = storage;
    rb->capacity = capacity;
    rb->head = 0U;
    rb->tail = 0U;
    rb->count = 0U;
    return true;
}

bool ringbuf_push(ringbuf_t *rb, uint8_t byte) {
    if (rb == NULL || rb->buf == NULL || rb->count >= rb->capacity) {
        return false;
    }
    rb->buf[rb->head] = byte;
    rb->head = (rb->head + 1U) % rb->capacity;
    rb->count++;
    return true;
}

bool ringbuf_pop(ringbuf_t *rb, uint8_t *out_byte) {
    if (rb == NULL || rb->buf == NULL || out_byte == NULL || rb->count == 0U) {
        return false;
    }
    *out_byte = rb->buf[rb->tail];
    rb->tail = (rb->tail + 1U) % rb->capacity;
    rb->count--;
    return true;
}

size_t ringbuf_count(const ringbuf_t *rb) {
    if (rb == NULL) {
        return 0U;
    }
    return rb->count;
}

bool ringbuf_is_full(const ringbuf_t *rb) {
    if (rb == NULL) {
        return false;
    }
    return rb->count >= rb->capacity;
}

bool ringbuf_is_empty(const ringbuf_t *rb) {
    if (rb == NULL) {
        return true;
    }
    return rb->count == 0U;
}
