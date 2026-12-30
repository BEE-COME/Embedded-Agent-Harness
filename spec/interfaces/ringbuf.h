#ifndef RINGBUF_H
#define RINGBUF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t *buf;
    size_t capacity;
    size_t head;
    size_t tail;
    size_t count;
} ringbuf_t;

bool ringbuf_init(ringbuf_t *rb, uint8_t *storage, size_t capacity);
bool ringbuf_push(ringbuf_t *rb, uint8_t byte);
bool ringbuf_pop(ringbuf_t *rb, uint8_t *out_byte);
size_t ringbuf_count(const ringbuf_t *rb);
bool ringbuf_is_full(const ringbuf_t *rb);
bool ringbuf_is_empty(const ringbuf_t *rb);

#endif /* RINGBUF_H */
