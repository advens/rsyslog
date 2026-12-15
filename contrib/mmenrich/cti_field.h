/* SPDX-License-Identifier: Apache-2.0 */

/* Copyright 2026 Advens */

/* cti_field.h: what kind of indicator an event field holds, and the value a
 * URL lookup reads.
 *
 * A lookup mapping names a field. The field's ECS role says what the value
 * is: source.ip holds an address, url.domain a host, file.hash.sha256 a
 * digest. libenrich matches each type its own way (a host through the
 * domains that contain it, a URL whole and then through its host), so the
 * lookup passes that type instead of guessing it from the value's shape.
 * A field with no known role keeps the guess (ENRICH_TYPE_AUTO), and a
 * mapping may name the type itself.
 *
 * Everything here runs at configuration time except cti_url_value, which
 * runs once per event for a host mapping and only copies bytes.
 */
#ifndef CTI_FIELD_H
#define CTI_FIELD_H

#include <stddef.h>
#include <string.h>

#include "enrich.h"

/* The type of an ECS field name, ENRICH_TYPE_AUTO when the name has no
 * indicator role. Exact names first, then the suffixes ECS repeats under
 * several parents (source.ip, client.ip; file.hash.sha256,
 * process.hash.md5; email.from.address). There is no ".domain" suffix:
 * user.domain and host.domain name a directory, not a DNS name. */
static inline int cti_field_type(const char *name) {
    static const struct {
        const char *name;
        int type;
    } exact[] = {
        {"url.full", ENRICH_TYPE_URL},
        {"url.original", ENRICH_TYPE_URL},
        {"http.request.referrer", ENRICH_TYPE_URL},
        {"url.domain", ENRICH_TYPE_HOST},
        {"url.registered_domain", ENRICH_TYPE_HOST},
        {"source.domain", ENRICH_TYPE_HOST},
        {"destination.domain", ENRICH_TYPE_HOST},
        {"client.domain", ENRICH_TYPE_HOST},
        {"server.domain", ENRICH_TYPE_HOST},
        {"dns.question.name", ENRICH_TYPE_HOST},
        {"dns.question.registered_domain", ENRICH_TYPE_HOST},
        {"tls.client.server_name", ENRICH_TYPE_HOST},
        {"tls.client.ja3", ENRICH_TYPE_DIGEST},
        {"tls.server.ja3s", ENRICH_TYPE_DIGEST},
        {"user.email", ENRICH_TYPE_EMAIL},
    };
    static const struct {
        const char *suffix;
        int type;
    } tail[] = {
        {".ip", ENRICH_TYPE_IP},
        {".hash.md5", ENRICH_TYPE_DIGEST},
        {".hash.sha1", ENRICH_TYPE_DIGEST},
        {".hash.sha256", ENRICH_TYPE_DIGEST},
        {".hash.sha384", ENRICH_TYPE_DIGEST},
        {".hash.sha512", ENRICH_TYPE_DIGEST},
        {".pe.imphash", ENRICH_TYPE_DIGEST},
        {".user.email", ENRICH_TYPE_EMAIL},
    };
    size_t n;

    if (name == NULL) return ENRICH_TYPE_AUTO;
    for (size_t i = 0; i < sizeof exact / sizeof exact[0]; i++)
        if (strcmp(name, exact[i].name) == 0) return exact[i].type;
    n = strlen(name);
    for (size_t i = 0; i < sizeof tail / sizeof tail[0]; i++) {
        size_t sl = strlen(tail[i].suffix);
        if (n > sl && memcmp(name + n - sl, tail[i].suffix, sl) == 0) return tail[i].type;
    }
    /* email.from.address, email.to.address, email.cc.address, ... */
    if (n > 14 && strncmp(name, "email.", 6) == 0 && strcmp(name + n - 8, ".address") == 0) return ENRICH_TYPE_EMAIL;
    return ENRICH_TYPE_AUTO;
}

/* The type a mapping names after its target ("key:target:host").
 * 1 and *type set, or 0 for a word that is not a type. */
static inline int cti_type_from_word(const char *word, int *type) {
    static const struct {
        const char *word;
        int type;
    } words[] = {
        {"auto", ENRICH_TYPE_AUTO},     {"ip", ENRICH_TYPE_IP},       {"host", ENRICH_TYPE_HOST},
        {"domain", ENRICH_TYPE_DOMAIN}, {"url", ENRICH_TYPE_URL},     {"digest", ENRICH_TYPE_DIGEST},
        {"email", ENRICH_TYPE_EMAIL},   {"other", ENRICH_TYPE_OTHER},
    };
    if (word == NULL) return 0;
    for (size_t i = 0; i < sizeof words / sizeof words[0]; i++) {
        if (strcmp(word, words[i].word) == 0) {
            *type = words[i].type;
            return 1;
        }
    }
    return 0;
}

/* The longest URL a lookup takes; a longer one is refused by libenrich. */
#define CTI_URL_MAX 4096

/* The value a host mapping looks up as a URL, given the event's
 * url.original (orig, olen; olen 0 when absent).
 *
 * - An absolute url.original ("scheme://...") is the URL itself.
 * - A path ("/...") is joined to the host into buf: "host/path?query".
 * - Anything else, or a join longer than cap, gives 0: the host is looked
 *   up alone, as a host.
 *
 * A URL lookup tries the URL and then its host and parent domains, so one
 * lookup covers what the host lookup would have found. */
static inline size_t cti_url_value(
    const char *host, size_t hlen, const char *orig, size_t olen, char *buf, size_t cap, const char **out) {
    if (orig == NULL || olen == 0 || hlen == 0) return 0;
    if (orig[0] == '/') {
        if (hlen + olen > cap) return 0;
        memcpy(buf, host, hlen);
        memcpy(buf + hlen, orig, olen);
        *out = buf;
        return hlen + olen;
    }
    if (!((orig[0] >= 'a' && orig[0] <= 'z') || (orig[0] >= 'A' && orig[0] <= 'Z'))) return 0;
    for (size_t i = 1; i < olen && i < 33; i++) {
        char c = orig[i];
        if (c == ':') {
            if (i + 3 <= olen && orig[i + 1] == '/' && orig[i + 2] == '/' && olen <= cap) {
                *out = orig;
                return olen;
            }
            return 0;
        }
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '-' ||
              c == '.'))
            return 0;
    }
    return 0;
}

#endif
