#include "cJSON.h"
#include "cJSON_Utils.h"
#include <assert.h>
int main(void) {
    cJSON *target = cJSON_Parse("{\"a\": [1, 2, 3]}");
    cJSON *patch = cJSON_GetObjectItemCaseSensitive(target, "a");
    cJSON *out = cJSONUtils_MergePatchCaseSensitive(target, patch);
    assert(out != NULL);
    cJSON_Delete(out);
    return 0;
}
