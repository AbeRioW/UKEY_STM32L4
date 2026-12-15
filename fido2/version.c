#include "version.h"
#include "app.h"

const version_t firmware_version 
#ifdef UKEY
__attribute__ ((section (".flag"))) __attribute__ ((__used__)) 
#endif
    =  {
      .major = UKEY_VERSION_MAJ,
      .minor = UKEY_VERSION_MIN,
      .patch = UKEY_VERSION_PATCH,
      .reserved = 0
    };


// from tinycbor, for a quick static_assert
#include <compilersupport_p.h>
cbor_static_assert(sizeof(version_t) == 4);
