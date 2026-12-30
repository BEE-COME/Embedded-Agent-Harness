#include "platform_port.h"

static unsigned int s_critical_depth = 0U;

void platform_enter_critical(void) {
    s_critical_depth++;
}

void platform_exit_critical(void) {
    if (s_critical_depth > 0U) {
        s_critical_depth--;
    }
}
