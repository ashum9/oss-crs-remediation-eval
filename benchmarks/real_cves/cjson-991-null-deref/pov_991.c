#include "cJSON.h"
#include <math.h>
#include <assert.h>
int main(void) {
    double r = cJSON_SetNumberHelper(NULL, 42.0);
    assert(isnan(r));
    return 0;
}
