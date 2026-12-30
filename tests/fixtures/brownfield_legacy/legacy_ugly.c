#include <stdlib.h>

/* Intentionally ugly legacy file outside brownfield whitelist. */
int legacy_ugly_func(int a, int b, int c, int d, int e) {
    void *p = malloc(16);
    if (p == NULL) return -1;
    free(p);
    if (a > 0 && b > 0 && c > 0) {
        if (d > 0 || e > 0) {
            if (a > b && b > c) {
                if (c > d && d > e) {
                    return 1;
                }
            }
        }
    }
    if (a < 0) return -2;
    if (b < 0) return -3;
    return 0;
}
