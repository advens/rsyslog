/* SPDX-License-Identifier: Apache-2.0 */

/* test_ua_family.c: the user_agent.name alias file loader (ua_family.h).
 *
 * Copyright 2026 Advens.
 * Licensed under the Apache License, Version 2.0.
 *
 * Build: make -f Makefile.dev test-ua-family
 */

#include <stdio.h>
#include <string.h>

#include "ua_family.h"

static int failures;

static void check(int cond, const char *what) {
    if (!cond) {
        printf("  FAIL %s\n", what);
        failures++;
    }
}

static int family_is(const char *ua, const char *want) {
    const char *out = NULL;
    size_t olen = 0;
    char buf[ECS_DERIVE_BUFSZ];
    return ecs_derive_apply(ECS_XF_UA_FAMILY, ua, strlen(ua), &out, &olen, buf, sizeof buf) && olen == strlen(want) &&
           memcmp(out, want, olen) == 0;
}

static void refused(const char *json, const char *want_err, const char *what) {
    char err[160] = "";
    ecs_ua_aliases_t *t = ua_family_load_json(json, err, sizeof err);
    check(t == NULL && strstr(err, want_err) != NULL, what);
    if (t == NULL && strstr(err, want_err) == NULL) printf("    error was: %s\n", err);
    ecs_ua_aliases_free(t);
}

int main(int argc, char **argv) {
    char err[160] = "";
    ecs_ua_aliases_t *t;

    printf("ua_family loader\n");
    t = ua_family_load_json(
        "{\"version\": 1, \"aliases\": {\"python-requests\": \"python\", \"aiohttp\": \"python\", "
        "\"Go-http-client\": \"go\", \"masscan\": \"scanner\"}}",
        err, sizeof err);
    check(t != NULL && t->count == 4, "a valid file loads every alias");
    ecs_ua_aliases_use(t);
    check(family_is("python-requests/2.31", "python"), "python-requests is python");
    check(family_is("aiohttp/3.9", "python"), "two tokens share a family");
    check(family_is("go-http-client/2.0", "go"), "a key with capitals matches lowercase");
    check(family_is("masscan/1.3", "scanner"), "masscan is scanner");
    check(family_is("wget/1.21", "wget"), "an unlisted tool is itself");
    ecs_ua_aliases_use(NULL);
    ecs_ua_aliases_free(t);

    refused("[1]", "not a JSON object", "an array is refused");
    refused("{\"aliases\": {}}", "version", "a missing version is refused");
    refused("{\"version\": 2, \"aliases\": {}}", "version", "version 2 is refused");
    refused("{\"version\": 1, \"aliases\": []}", "aliases", "aliases as an array is refused");
    refused("{\"version\": 1, \"aliases\": {\"curl\": 1}}", "not a string", "a number as family is refused");
    refused("{\"version\": 1, \"aliases\": {\"a/b\": \"x\"}}", "not a valid", "a key with '/' is refused");
    refused("{\"version\": 1, \"aliases\": {\"curl\": \"\"}}", "not a valid", "an empty family is refused");
    refused("{\"version\": 1, \"aliases\": {\"Nmap\": \"scanner\", \"nmap\": \"scanner\"}}", "twice",
            "a key listed twice in two cases is refused");

    t = ua_family_load_json("{\"version\": 1, \"aliases\": {}}", err, sizeof err);
    check(t != NULL && t->count == 0, "an empty alias set loads");
    ecs_ua_aliases_free(t);

    t = ua_family_load("/nonexistent/ua_family.json", err, sizeof err);
    check(t == NULL && strstr(err, "cannot open") != NULL, "a missing file is reported");

    /* The catalog's own file, when the caller names it. */
    if (argc > 1) {
        t = ua_family_load(argv[1], err, sizeof err);
        check(t != NULL && t->count > 0, "the catalog file loads");
        if (t == NULL) printf("    %s: %s\n", argv[1], err);
        ecs_ua_aliases_use(t);
        check(family_is("python-requests/2.31", "python"), "the catalog maps python-requests to python");
        check(family_is("zgrab/0.x", "scanner"), "the catalog maps zgrab to scanner");
        ecs_ua_aliases_use(NULL);
        ecs_ua_aliases_free(t);
    }

    if (failures) {
        printf("\n%d check(s) FAILED\n", failures);
        return 1;
    }
    printf("\nall checks passed\n");
    return 0;
}
