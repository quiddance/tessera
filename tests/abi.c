#include "tessera.h"
#include <assert.h>
#include <stdint.h>

int main(void) {
    assert(tessera_capabilities_v1() == 3);
    assert(tessera_start_v1(255, "", "") == NULL);
    assert(tessera_start_v1(1, NULL, NULL) == NULL);
    assert(tessera_poll_v1(NULL, NULL, 0) == -1);
    tessera_release_v1(NULL);
    return 0;
}
