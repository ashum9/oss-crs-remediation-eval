#include <math.h>
#include "cJSON.c"

double nondet_double(void);
_Bool nondet_bool(void);

int main(void) {
    cJSON item = {0};
    double d = nondet_double();
    _Bool is_null = nondet_bool();
    cJSON *ptr = is_null ? (void *)0 : &item;
    double r = cJSON_SetNumberHelper(ptr, d);
    if (is_null) {
        __CPROVER_assert(r != r, "NULL object must return NAN");
    } else if (d == d) {
        __CPROVER_assert(
            r == d && item.valuedouble == d,
            "non-NULL object must store and return d"
        );
    }
    return 0;
}
