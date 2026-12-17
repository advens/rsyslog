/* SPDX-License-Identifier: Apache-2.0 */

/* test_ecs_derive.c: the ECS derive contract: transforms and table shape.
 *
 * Copyright 2026 Advens.
 * Licensed under the Apache License, Version 2.0.
 *
 * Two things are pinned here.
 *
 * TRANSFORMS. ECS_XF_LOWER writes into the caller's scratch buffer, so the
 * bound matters.
 *
 * TABLE SHAPE. mmenrich_emit_derived_ecs walks this table on EVERY event and
 * probes the source once per contiguous same-source group. That is what keeps
 * the table growable: a source carrying none of these fields costs one arena
 * lookup per group, not one per row. Splitting a group silently doubles its
 * cost, so the grouping is asserted, not just documented.
 *
 * Build: make -f Makefile.dev test-derive
 */

#include <stdio.h>
#include <string.h>

#include "ecs_derive.h"

static int failures;

static void check(int cond, const char* what) {
    if (!cond) {
        printf("  FAIL %s\n", what);
        failures++;
    }
}

/* Apply a transform and compare the result to `want`. */
static void xf_eq(int xf, const char* in, const char* want, const char* what) {
    const char* out = NULL;
    size_t olen = 0;
    char buf[ECS_DERIVE_BUFSZ];
    if (!ecs_derive_apply(xf, in, strlen(in), &out, &olen, buf, sizeof buf)) {
        printf("  FAIL %s: transform returned 0\n", what);
        failures++;
        return;
    }
    if (olen != strlen(want) || memcmp(out, want, olen) != 0) {
        printf("  FAIL %s: got '%.*s', want '%s'\n", what, (int)olen, out, want);
        failures++;
    }
}

/* A source reader over a fixed (name,value) table, standing in for the arena. */
typedef struct {
    const char* const (*rows)[2];
    size_t n;
} fake_src_t;

static int fake_get(void* ctx, const char* name, const char** val, size_t* vlen) {
    fake_src_t* f = (fake_src_t*)ctx;
    for (size_t i = 0; i < f->n; i++) {
        if (strcmp(f->rows[i][0], name) == 0) {
            *val = f->rows[i][1];
            *vlen = strlen(f->rows[i][1]);
            return 1; /* ecs_src_get_fn: non-zero = found */
        }
    }
    return 0;
}

int main(void) {
    printf("ecs_derive contract\n");

    printf("transforms\n");
    xf_eq(ECS_XF_IDENTITY, "203.0.113.9", "203.0.113.9", "IDENTITY is verbatim");
    xf_eq(ECS_XF_LOWER, "TCP", "tcp", "LOWER folds ASCII letters");
    xf_eq(ECS_XF_LOWER, "UDP", "udp", "LOWER folds UDP");
    xf_eq(ECS_XF_LOWER, "tls", "tls", "LOWER leaves lowercase alone");
    xf_eq(ECS_XF_LOWER, "IPv6-ICMP", "ipv6-icmp", "LOWER keeps non-alpha bytes");
    xf_eq(ECS_XF_URL_PATH, "/a/b?x=1", "/a/b", "URL_PATH truncates at query");
    xf_eq(ECS_XF_URL_PATH, "/a/b#f", "/a/b", "URL_PATH truncates at fragment");

    printf("absolute URLs\n");
    {
        /* Each row: url.original, then scheme, domain, port, path, query.
         * NULL: the transform derives nothing. */
        static const char* const cases[][6] = {
            {"http://evil.example:8080/a/b?x=1", "http", "evil.example", "8080", "/a/b", "x=1"},
            {"https://evil.example/a/b", "https", "evil.example", NULL, "/a/b", NULL},
            {"HTTP://Evil.Example", "HTTP", "Evil.Example", NULL, "/", NULL},
            {"http://evil.example?q=1#f", "http", "evil.example", NULL, "/", "q=1"},
            {"http://evil.example:/a", "http", "evil.example", NULL, "/a", NULL},
            {"http://[2001:db8::1]:8443/p?a#b", "http", "[2001:db8::1]", "8443", "/p", "a"},
            {"http://[2001:db8::1]/", "http", "[2001:db8::1]", NULL, "/", NULL},
            {"ftp://user:secret@files.example/x", "ftp", "files.example", NULL, "/x", NULL},
            {"http://a@b@host.example/", "http", "host.example", NULL, "/", NULL},
            {"http://evil.example/a?", "http", "evil.example", NULL, "/a", NULL},
            /* Malformed authority: nothing is derived, url.path included. */
            {"http:///a", NULL, NULL, NULL, NULL, NULL},
            {"http://evil.example:80x/a", NULL, NULL, NULL, NULL, NULL},
            {"http://evil.example:123456/a", NULL, NULL, NULL, NULL, NULL},
            {"http://evil.example:65536/a", NULL, NULL, NULL, NULL, NULL},
            {"http://[2001:db8::1/a", NULL, NULL, NULL, NULL, NULL},
            {"http://[]/a", NULL, NULL, NULL, NULL, NULL},
            {"http://ev il.example/a", NULL, NULL, NULL, NULL, NULL},
            {"http://user@/a?q", NULL, NULL, NULL, NULL, NULL},
            /* Path-only and non-URL values keep the path rule. */
            {"/a/b?x=1&y=2#f", NULL, NULL, NULL, "/a/b", "x=1&y=2"},
            {"/redirect?u=http://evil.example/", NULL, NULL, NULL, "/redirect", "u=http://evil.example/"},
            {"evil.example/a", NULL, NULL, NULL, "evil.example/a", NULL},
            {"1http://evil.example/", NULL, NULL, NULL, "1http://evil.example/", NULL},
            {"mailto:a@b.example", NULL, NULL, NULL, "mailto:a@b.example", NULL},
        };
        static const int xfs[5] = {ECS_XF_URL_SCHEME, ECS_XF_URL_DOMAIN, ECS_XF_URL_PORT, ECS_XF_URL_PATH,
                                   ECS_XF_URL_QUERY};
        static const char* const names[5] = {"scheme", "domain", "port", "path", "query"};
        for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
            for (size_t k = 0; k < 5; k++) {
                const char* want = cases[i][k + 1];
                char what[160];
                snprintf(what, sizeof what, "%s of '%s'", names[k], cases[i][0]);
                if (want != NULL) {
                    xf_eq(xfs[k], cases[i][0], want, what);
                } else {
                    const char* out = NULL;
                    size_t olen = 0;
                    char buf[ECS_DERIVE_BUFSZ];
                    if (ecs_derive_apply(xfs[k], cases[i][0], strlen(cases[i][0]), &out, &olen, buf, sizeof buf)) {
                        printf("  FAIL %s: derived '%.*s', want nothing\n", what, (int)olen, out);
                        failures++;
                    }
                }
            }
        }

        /* A host past 253 bytes is malformed; 253 is accepted. */
        char url[300];
        memcpy(url, "http://", 7);
        memset(url + 7, 'a', 253);
        memcpy(url + 7 + 253, "/x", 3);
        {
            const char* out = NULL;
            size_t olen = 0;
            char buf[ECS_DERIVE_BUFSZ];
            check(
                ecs_derive_apply(ECS_XF_URL_DOMAIN, url, strlen(url), &out, &olen, buf, sizeof buf) == 1 && olen == 253,
                "a 253-byte host is accepted");
            memset(url + 7, 'a', 254);
            memcpy(url + 7 + 254, "/x", 3);
            check(ecs_derive_apply(ECS_XF_URL_DOMAIN, url, strlen(url), &out, &olen, buf, sizeof buf) == 0,
                  "a 254-byte host is refused");
        }

        /* No derived URL part ever carries the user information. */
        {
            const char* u = "https://admin:hunter2@host.example:8443/p?q";
            for (size_t k = 0; k < 5; k++) {
                const char* out = NULL;
                size_t olen = 0;
                char buf[ECS_DERIVE_BUFSZ];
                if (ecs_derive_apply(xfs[k], u, strlen(u), &out, &olen, buf, sizeof buf)) {
                    for (size_t j = 0; j + 7 <= olen; j++) check(memcmp(out + j, "hunter2", 7) != 0, "no password");
                    for (size_t j = 0; j + 5 <= olen; j++) check(memcmp(out + j, "admin", 5) != 0, "no user name");
                }
            }
        }
    }

    /* The vendor-verb normalization that makes one firewall rule cover every
     * firewall instead of only pf. */
    xf_eq(ECS_XF_FW_DISPOSITION, "pass", "allowed", "pf pass -> allowed");
    xf_eq(ECS_XF_FW_DISPOSITION, "ACCEPT", "allowed", "iptables ACCEPT -> allowed");
    xf_eq(ECS_XF_FW_DISPOSITION, "allow", "allowed", "haproxy allow -> allowed");
    xf_eq(ECS_XF_FW_DISPOSITION, "block", "denied", "pf block -> denied");
    xf_eq(ECS_XF_FW_DISPOSITION, "DROP", "denied", "iptables DROP -> denied");
    xf_eq(ECS_XF_FW_DISPOSITION, "reject", "denied", "reject -> denied");
    xf_eq(ECS_XF_FW_DISPOSITION, "Deny", "denied", "mixed case is folded");

    /* Translation verbs must NOT normalize: pf logs a nat record AND a pass
     * record for the same flow, so mapping both would double-fire every allow
     * rule. Unrelated action vocabularies must not be guessed at either. */
    {
        const char* out = NULL;
        size_t olen = 0;
        char buf[ECS_DERIVE_BUFSZ];
        const char* unmapped[] = {"nat", "rdr", "connection", "ids_alert", "start", "end", ""};
        for (size_t i = 0; i < sizeof unmapped / sizeof unmapped[0]; i++) {
            if (ecs_derive_apply(ECS_XF_FW_DISPOSITION, unmapped[i], strlen(unmapped[i]), &out, &olen, buf,
                                 sizeof buf)) {
                printf("  FAIL '%s' must not normalize to an event.type\n", unmapped[i]);
                failures++;
            }
        }
        const char* longverb = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        check(ecs_derive_apply(ECS_XF_FW_DISPOSITION, longverb, strlen(longverb), &out, &olen, buf, sizeof buf) == 0,
              "an over-long verb is rejected, not truncated");
    }

    /* LOWER must fail closed rather than truncate: a clipped protocol token
     * could match the wrong rule, an absent field simply does not match. */
    {
        char small[8];
        const char* out = NULL;
        size_t olen = 0;
        const char* longv = "AAAAAAAAAAAAAAAAAAAAAAAA";
        check(ecs_derive_apply(ECS_XF_LOWER, longv, strlen(longv), &out, &olen, small, sizeof small) == 0,
              "LOWER fails closed when the value exceeds the buffer");
        check(ecs_derive_apply(ECS_XF_LOWER, "", 0, &out, &olen, small, sizeof small) == 1 && olen == 0,
              "LOWER accepts an empty value");
    }

    /* An unknown transform id must not fabricate a value. */
    {
        const char* out = NULL;
        size_t olen = 0;
        char buf[ECS_DERIVE_BUFSZ];
        check(ecs_derive_apply(9999, "x", 1, &out, &olen, buf, sizeof buf) == 0, "unknown transform id is rejected");
    }

    printf("table shape\n");
    /* Rows sharing a source must be contiguous: the emitter probes once per
     * group, so a split group is a silent per-event regression. */
    {
        /* For each source, every row between its first and last occurrence must
         * carry that same source: otherwise the group is split and the emitter
         * probes it more than once per event. */
        int split = 0;
        for (size_t i = 0; i < ECS_DERIVE_COUNT; i++) {
            const char* src = ecs_derive_table[i].source;
            size_t first = i, last = i;
            for (size_t k = 0; k < ECS_DERIVE_COUNT; k++) {
                if (strcmp(ecs_derive_table[k].source, src) != 0) continue;
                if (k < first) first = k;
                if (k > last) last = k;
            }
            for (size_t k = first; k <= last; k++) {
                if (strcmp(ecs_derive_table[k].source, src) != 0) {
                    printf("  FAIL source '%s' is split: row %zu ('%s') sits inside it\n", src, k,
                           ecs_derive_table[k].source);
                    split = 1;
                }
            }
        }
        check(!split, "same-source rows are contiguous");
    }

    /* A derived field may appear only once: the Python mirror is a dict keyed by
     * the derived name, so a duplicate would silently collapse and break parity. */
    {
        int dup = 0;
        for (size_t i = 0; i < ECS_DERIVE_COUNT; i++)
            for (size_t j = i + 1; j < ECS_DERIVE_COUNT; j++)
                if (strcmp(ecs_derive_table[i].derived, ecs_derive_table[j].derived) == 0) {
                    printf("  FAIL duplicate derived field '%s'\n", ecs_derive_table[i].derived);
                    dup = 1;
                }
        check(!dup, "each derived field is declared once");
    }

    printf("lookup\n");
    {
        static const char* const rows[][2] = {
            {"dns.question.name", "example.test"},
            {"event.action", "ACCEPT"},
        };
        fake_src_t ctx = {rows, sizeof rows / sizeof rows[0]};
        const char* out = NULL;
        size_t olen = 0;
        char buf[ECS_DERIVE_BUFSZ];

        check(!ecs_derive_lookup("source.ip", fake_get, &ctx, &out, &olen, buf, sizeof buf),
              "source.ip misses when the field is absent");
        check(ecs_derive_lookup("dns.question.name_entropy", fake_get, &ctx, &out, &olen, buf, sizeof buf) && olen > 0,
              "dns entropy resolves from dns.question.name");
        check(ecs_derive_lookup("event.type", fake_get, &ctx, &out, &olen, buf, sizeof buf) &&
                  olen == strlen("allowed") && memcmp(out, "allowed", olen) == 0,
              "event.type normalizes an iptables ACCEPT");
        check(!ecs_derive_lookup("destination.ip", fake_get, &ctx, &out, &olen, buf, sizeof buf),
              "destination.ip is not a derived field");
        check(!ecs_derive_lookup("not.a.field", fake_get, &ctx, &out, &olen, buf, sizeof buf),
              "an unknown field name does not resolve");
    }

    printf("user agent family\n");
    {
        static const char chrome[] =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/120.0.0.0 Safari/537.36";
        static const char edge[] =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/120.0.0.0 Safari/537.36 Edg/120.0.2210.91";
        static const char opera[] =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/119.0.0.0 Safari/537.36 OPR/105.0.0.0";
        static const char* const pairs[][2] = {
            {"python-requests", "python"}, {"Go-http-client", "go"}, {"zgrab", "scanner"}, {"ffuf", "fuzzer"}};
        const char* out = NULL;
        size_t olen = 0;
        char buf[ECS_DERIVE_BUFSZ], small[ECS_UA_TOKEN_MAX];
        char longtok[64];
        ecs_ua_aliases_t* t;

        xf_eq(ECS_XF_UA_FAMILY, "", "empty", "an empty user agent is empty");
        xf_eq(ECS_XF_UA_FAMILY, "-", "empty", "a web server's '-' is empty");
        xf_eq(ECS_XF_UA_FAMILY, "  ", "empty", "a blank user agent is empty");
        xf_eq(ECS_XF_UA_FAMILY, chrome, "chrome", "Chrome also names Safari and stays chrome");
        xf_eq(ECS_XF_UA_FAMILY, edge, "edge", "Edg wins over Chrome and Safari");
        xf_eq(ECS_XF_UA_FAMILY, opera, "opera", "OPR wins over Chrome and Safari");
        xf_eq(ECS_XF_UA_FAMILY, "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0", "firefox",
              "Firefox");
        xf_eq(ECS_XF_UA_FAMILY,
              "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) "
              "Version/17.1 Safari/605.1.15",
              "safari", "Safari alone");
        xf_eq(ECS_XF_UA_FAMILY, "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "browser",
              "a Mozilla UA naming no known browser is browser");
        xf_eq(ECS_XF_UA_FAMILY, "MOZILLA/5.0 (x) CHROME/1", "chrome", "product tokens ignore case");
        xf_eq(ECS_XF_UA_FAMILY, "Mozilla/5.0 (x) XChrome/1", "browser", "a token must be the whole name");
        xf_eq(ECS_XF_UA_FAMILY, "curl/8.4.0", "curl", "a tool is its own family");
        xf_eq(ECS_XF_UA_FAMILY, " curl/8.4.0", "curl", "leading blanks are skipped");
        xf_eq(ECS_XF_UA_FAMILY, "sqlmap/1.7.2#stable (https://sqlmap.org)", "sqlmap", "the token stops at '/'");
        xf_eq(ECS_XF_UA_FAMILY, "Nmap Scripting Engine", "nmap", "the token stops at a blank");
        xf_eq(ECS_XF_UA_FAMILY, "python-requests/2.31.0", "python-requests", "no table: the token itself");
        check(!ecs_derive_apply(ECS_XF_UA_FAMILY, "/1.0", 4, &out, &olen, buf, sizeof buf),
              "a value starting with '/' names no product");
        check(!ecs_derive_apply(ECS_XF_UA_FAMILY, "curl/8", 6, &out, &olen, small, sizeof small),
              "a buffer too small for a token derives nothing");

        memset(longtok, 'a', 40);
        memcpy(longtok + 40, "/1", 3);
        check(ecs_derive_apply(ECS_XF_UA_FAMILY, longtok, strlen(longtok), &out, &olen, buf, sizeof buf) &&
                  olen == ECS_UA_TOKEN_MAX && memcmp(out, longtok, olen) == 0,
              "a long token is cut to ECS_UA_TOKEN_MAX bytes");
        memset(longtok, 'a', 31);
        memcpy(longtok + 31, "\xc3\xa9xyz/1", 8);
        check(ecs_derive_apply(ECS_XF_UA_FAMILY, longtok, strlen(longtok), &out, &olen, buf, sizeof buf) && olen == 31,
              "the cut does not split a UTF-8 character");

        t = ecs_ua_aliases_new(sizeof pairs / sizeof pairs[0]);
        check(t != NULL, "an alias table is built");
        for (size_t i = 0; t != NULL && i < sizeof pairs / sizeof pairs[0]; i++)
            check(ecs_ua_aliases_add(t, pairs[i][0], strlen(pairs[i][0]), pairs[i][1], strlen(pairs[i][1])) == 0,
                  "an alias is added");
        check(ecs_ua_aliases_add(t, "ZGRAB", 5, "x", 1) == -2, "keys ignore case: ZGRAB is zgrab again");
        check(ecs_ua_aliases_add(t, "a/b", 3, "x", 1) == -1, "a key holding '/' is refused");
        check(ecs_ua_aliases_add(t, "a b", 3, "x", 1) == -1, "a key holding a blank is refused");
        check(ecs_ua_aliases_add(t, "abc", 3, "", 0) == -1, "an empty family is refused");
        check(ecs_ua_aliases_add(t, longtok, 33, "x", 1) == -1, "a key over ECS_UA_TOKEN_MAX is refused");
        ecs_ua_aliases_use(t);
        xf_eq(ECS_XF_UA_FAMILY, "python-requests/2.31.0", "python", "an alias names the family");
        xf_eq(ECS_XF_UA_FAMILY, "Python-Requests/2.31.0", "python", "the alias ignores the token's case");
        xf_eq(ECS_XF_UA_FAMILY, "Go-http-client/1.1", "go", "an alias stored with capitals matches");
        xf_eq(ECS_XF_UA_FAMILY, "curl/8.4.0", "curl", "a token with no alias is still itself");
        xf_eq(ECS_XF_UA_FAMILY, chrome, "chrome", "the table does not touch browsers");
        {
            static const char* const ua_rows[][2] = {{"user_agent.original", "zgrab/0.x"}};
            fake_src_t f = {ua_rows, 1};
            check(ecs_derive_lookup("user_agent.name", fake_get, &f, &out, &olen, buf, sizeof buf) && olen == 7 &&
                      memcmp(out, "scanner", 7) == 0,
                  "user_agent.name derives from user_agent.original");
        }
        ecs_ua_aliases_use(NULL);
        ecs_ua_aliases_free(t);
        xf_eq(ECS_XF_UA_FAMILY, "python-requests/2.31.0", "python-requests", "a released table is no longer read");
    }

    printf("geo base\n");
    {
        char gbuf[32];
        check(ecs_geo_base("source.ip", gbuf, sizeof gbuf) && strcmp(gbuf, "!source") == 0, "source.ip stamps !source");
        check(ecs_geo_base("destination.ip", gbuf, sizeof gbuf) && strcmp(gbuf, "!destination") == 0,
              "destination.ip stamps !destination");
        check(ecs_geo_base("src_ip", gbuf, sizeof gbuf) && strcmp(gbuf, "!src_ip") == 0, "src_ip stamps !src_ip");
        check(ecs_geo_base("dest_ip", gbuf, sizeof gbuf) && strcmp(gbuf, "!dest_ip") == 0, "dest_ip stamps !dest_ip");
        check(ecs_geo_base("src", gbuf, sizeof gbuf) && strcmp(gbuf, "!source") == 0, "CEF src stamps !source");
        check(ecs_geo_base("dst", gbuf, sizeof gbuf) && strcmp(gbuf, "!destination") == 0,
              "CEF dst stamps !destination");
        check(ecs_geo_base("proto", gbuf, sizeof gbuf) && strcmp(gbuf, "!proto") == 0,
              "a non-ip scalar keeps its own name");
        check(ecs_geo_base("src_ip", gbuf, 3) == 0, "too-small buffer is rejected");
    }

    if (failures) {
        printf("\n%d check(s) FAILED\n", failures);
        return 1;
    }
    printf("\nall checks passed\n");
    return 0;
}
