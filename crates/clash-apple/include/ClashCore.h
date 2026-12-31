// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef CLASH_CORE_H
#define CLASH_CORE_H

#ifdef __cplusplus
extern "C" {
#endif

/// The core's version. The string stays valid for the life of the process; do not free it.
const char *_Nonnull clash_core_version(void);

#ifdef __cplusplus
}
#endif

#endif
