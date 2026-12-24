/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn-service: where it keeps its files, and the profiles
 *
 * Its files are in %ProgramData%\uvpn, the profiles (uvpn configs) in config
 * there, each as NAME.conf
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */
#ifndef UVPN_PROFILES_H
#define UVPN_PROFILES_H

#include <stdbool.h>
#include <stddef.h>
#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PROFILE_NAME 65 /* a profile's name, with its NUL */
#define MAX_PROFILE  (256 * 1024)

/* Make our directories the service's own (see there); false if they cannot be */
bool make_dirs(void);

/* The file @name of ours; @name "": the directory they are in */
void data_file(const wchar_t *name, wchar_t *path, size_t len);

/* May a profile have this name (it becomes a file's)? */
bool profile_valid_name(const char *name);
/* The file of the profile @name, there or not; false if it cannot have one */
bool profile_path(const char *name, wchar_t *path, size_t len);
/* The same, and false if there is no such profile */
bool profile_find(const char *name, wchar_t *path, size_t len);
typedef char profile_name[PROFILE_NAME];
/* The profiles' names, sorted, in *@names, for free(); how many */
int profile_list(profile_name **names);

/* Are the @n bytes at @text a profile the service may give uvpn?  False with
 * the reason in @err (profile_check.c) */
bool profile_check(const char *text, size_t n, char *err, size_t errlen);

#ifdef __cplusplus
}
#endif

#endif /* UVPN_PROFILES_H */
