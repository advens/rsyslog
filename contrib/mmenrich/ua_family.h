/* SPDX-License-Identifier: Apache-2.0 */

/* ua_family.h
 * Loads the user-agent family aliases that ECS_XF_UA_FAMILY reads
 * (user_agent.name). The file is a JSON object:
 *
 *   {"version": 1, "aliases": {"python-requests": "python", "zgrab": "scanner"}}
 *
 * Each key is a product token as a client sends it before its '/', each value
 * the family it belongs to. Keys are compared ASCII-case-insensitively; both
 * sides are 1 to ECS_UA_TOKEN_MAX printable ASCII bytes.
 *
 * Copyright 2026 Advens.
 * Author: Jeremie Jourdin <jeremie.jourdin@advens.fr>
 *
 * Licensed under the Apache License, Version 2.0.
 */

#ifndef UA_FAMILY_H
#define UA_FAMILY_H

#include <json.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ecs_derive.h"

#define UA_FAMILY_FILE_MAX (1024 * 1024)

/* The table the JSON text describes, or NULL with a reason in err. */
static __attribute__((unused)) ecs_ua_aliases_t *ua_family_load_json(const char *text, char *err, size_t errlen) {
    struct json_object *root = NULL, *ver, *aliases;
    ecs_ua_aliases_t *t = NULL;

    if (text == NULL || (root = json_tokener_parse(text)) == NULL || json_object_get_type(root) != json_type_object) {
        snprintf(err, errlen, "not a JSON object");
        goto fail;
    }
    if (!json_object_object_get_ex(root, "version", &ver) || json_object_get_type(ver) != json_type_int ||
        json_object_get_int(ver) != 1) {
        snprintf(err, errlen, "version is not 1");
        goto fail;
    }
    if (!json_object_object_get_ex(root, "aliases", &aliases) || json_object_get_type(aliases) != json_type_object) {
        snprintf(err, errlen, "aliases is not an object");
        goto fail;
    }
    t = ecs_ua_aliases_new((size_t)json_object_object_length(aliases));
    if (t == NULL) {
        snprintf(err, errlen, "too many aliases or out of memory");
        goto fail;
    }
    {
        struct json_object_iterator it = json_object_iter_begin(aliases);
        struct json_object_iterator end = json_object_iter_end(aliases);
        for (; !json_object_iter_equal(&it, &end); json_object_iter_next(&it)) {
            const char *key = json_object_iter_peek_name(&it);
            struct json_object *v = json_object_iter_peek_value(&it);
            int rc;
            if (json_object_get_type(v) != json_type_string) {
                snprintf(err, errlen, "alias '%.64s' is not a string", key);
                goto fail;
            }
            rc = ecs_ua_aliases_add(t, key, strlen(key), json_object_get_string(v),
                                    (size_t)json_object_get_string_len(v));
            if (rc != 0) {
                snprintf(err, errlen, "alias '%.64s' %s", key,
                         rc == -2 ? "is listed twice (keys ignore case)" : "is not a valid token and family");
                goto fail;
            }
        }
    }
    json_object_put(root);
    return t;
fail:
    if (root != NULL) json_object_put(root);
    ecs_ua_aliases_free(t);
    return NULL;
}

/* The table in the file at path, or NULL with a reason in err. */
static __attribute__((unused)) ecs_ua_aliases_t *ua_family_load(const char *path, char *err, size_t errlen) {
    FILE *fp;
    long sz;
    char *buf;
    ecs_ua_aliases_t *t;

    if (path == NULL || *path == '\0' || (fp = fopen(path, "rb")) == NULL) {
        snprintf(err, errlen, "cannot open the file");
        return NULL;
    }
    if (fseek(fp, 0, SEEK_END) != 0 || (sz = ftell(fp)) <= 0 || sz > UA_FAMILY_FILE_MAX ||
        fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        snprintf(err, errlen, "empty, unreadable or larger than %d bytes", UA_FAMILY_FILE_MAX);
        return NULL;
    }
    buf = (char *)malloc((size_t)sz + 1);
    if (buf == NULL) {
        fclose(fp);
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    if (fread(buf, 1, (size_t)sz, fp) != (size_t)sz) {
        free(buf);
        fclose(fp);
        snprintf(err, errlen, "short read");
        return NULL;
    }
    fclose(fp);
    buf[sz] = '\0';
    t = ua_family_load_json(buf, err, errlen);
    free(buf);
    return t;
}

#endif /* UA_FAMILY_H */
