#ifndef FIDO2_PR_DATA_MIGRATION_H
#define FIDO2_PR_DATA_MIGRATION_H

#include "storage.h"

void do_migration_if_required(AuthenticatorState* state_current);

#endif //FIDO2_PR_DATA_MIGRATION_H
