#include <stdlib.h>

void *modern_bad_alloc(void) {
    return malloc(32);
}
