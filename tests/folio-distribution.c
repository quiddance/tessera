#include "tessera.h"
#include <assert.h>
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    assert(!strcmp(tessera_folio_owner_origin_v1(), getenv("TESSERA_PROVIDER")));
    assert(!strcmp(tessera_folio_viewer_origin_v1(), getenv("AVEN_FOLIO_VIEWER_ORIGIN")));
    assert(tessera_capabilities_v1() == 0);
    assert(dlsym(RTLD_DEFAULT, "tessera_folio_v1"));
    assert(!dlsym(RTLD_DEFAULT, "tessera_manage_v1"));
    assert(!dlsym(RTLD_DEFAULT, "tessera_start_v2"));
    assert(!dlsym(RTLD_DEFAULT, "tessera_pair_v2"));
    return 0;
}
