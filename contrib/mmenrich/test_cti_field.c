/* SPDX-License-Identifier: Apache-2.0 */

/* Copyright 2026 Advens */

/* test_cti_field.c: the indicator type of an event field, the mapping type
 * words, and the URL a host mapping looks up.
 *
 * With a .thrt path as argument it also runs the lookups mmenrich makes
 * against that database (built by Makefile.dev from cti_field.csv): a host
 * joined to its path finds a URL indicator, a domain indicator still
 * matches through the joined URL, and a typed lookup refuses a value that
 * is not of its type. */
#include <stdio.h>
#include <string.h>

#include "cti_field.h"

static int failures;

static void check(int cond, const char *what) {
    if (cond) return;
    printf("  FAIL %s\n", what);
    failures++;
}

static void field_types(void) {
    static const struct {
        const char *name;
        int type;
    } cases[] = {
        {"source.ip", ENRICH_TYPE_IP},
        {"destination.ip", ENRICH_TYPE_IP},
        {"client.nat.ip", ENRICH_TYPE_IP},
        {"url.domain", ENRICH_TYPE_HOST},
        {"destination.domain", ENRICH_TYPE_HOST},
        {"dns.question.name", ENRICH_TYPE_HOST},
        {"tls.client.server_name", ENRICH_TYPE_HOST},
        {"url.full", ENRICH_TYPE_URL},
        {"url.original", ENRICH_TYPE_URL},
        {"http.request.referrer", ENRICH_TYPE_URL},
        {"file.hash.sha256", ENRICH_TYPE_DIGEST},
        {"process.hash.md5", ENRICH_TYPE_DIGEST},
        {"file.pe.imphash", ENRICH_TYPE_DIGEST},
        {"tls.client.ja3", ENRICH_TYPE_DIGEST},
        {"email.from.address", ENRICH_TYPE_EMAIL},
        {"email.to.address", ENRICH_TYPE_EMAIL},
        {"user.email", ENRICH_TYPE_EMAIL},
        {"source.user.email", ENRICH_TYPE_EMAIL},
        /* A directory domain is not a DNS name. */
        {"user.domain", ENRICH_TYPE_AUTO},
        {"host.domain", ENRICH_TYPE_AUTO},
        /* No ECS role: the value's shape decides. */
        {"src_ip", ENRICH_TYPE_AUTO},
        {"src", ENRICH_TYPE_AUTO},
        {"destination.address", ENRICH_TYPE_AUTO},
        {"ip", ENRICH_TYPE_AUTO},
        {"email.address", ENRICH_TYPE_AUTO},
        {"", ENRICH_TYPE_AUTO},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        char what[96];
        snprintf(what, sizeof what, "type of '%s'", cases[i].name);
        check(cti_field_type(cases[i].name) == cases[i].type, what);
    }
    check(cti_field_type(NULL) == ENRICH_TYPE_AUTO, "type of NULL");
}

static void type_words(void) {
    int t = -1;
    check(cti_type_from_word("host", &t) && t == ENRICH_TYPE_HOST, "word host");
    check(cti_type_from_word("url", &t) && t == ENRICH_TYPE_URL, "word url");
    check(cti_type_from_word("auto", &t) && t == ENRICH_TYPE_AUTO, "word auto");
    check(cti_type_from_word("email", &t) && t == ENRICH_TYPE_EMAIL, "word email");
    check(!cti_type_from_word("Host", &t), "words are lowercase");
    check(!cti_type_from_word("hostname", &t), "an unknown word is refused");
    check(!cti_type_from_word("", &t), "an empty word is refused");
    check(!cti_type_from_word(NULL, &t), "a NULL word is refused");
}

static void url_values(void) {
    char buf[64];
    const char *out = NULL;
    size_t n;

    n = cti_url_value("evil.example", 12, "/a/b?x=1", 8, buf, sizeof buf, &out);
    check(n == 20 && out == buf && memcmp(out, "evil.example/a/b?x=1", n) == 0, "a path is joined to the host");
    n = cti_url_value("evil.example", 12, "http://other.example/p", 22, buf, sizeof buf, &out);
    check(n == 22 && memcmp(out, "http://other.example/p", n) == 0, "an absolute url.original is the URL");
    check(cti_url_value("evil.example", 12, NULL, 0, buf, sizeof buf, &out) == 0, "no url.original: host alone");
    check(cti_url_value("evil.example", 12, "a/b", 3, buf, sizeof buf, &out) == 0, "a relative value: host alone");
    check(cti_url_value("evil.example", 12, "1http://x/", 10, buf, sizeof buf, &out) == 0,
          "a scheme starts with a letter");
    check(cti_url_value("evil.example", 12, "mailto:a@b", 10, buf, sizeof buf, &out) == 0,
          "a scheme without // is not a URL");
    check(cti_url_value("", 0, "/a", 2, buf, sizeof buf, &out) == 0, "no host: nothing to join");
    {
        char path[80];
        memset(path, 'a', sizeof path);
        path[0] = '/';
        check(cti_url_value("evil.example", 12, path, sizeof path, buf, sizeof buf, &out) == 0,
              "a join past the buffer: host alone");
    }
}

/* The lookups mmenrich makes, against a database holding
 * url http://www.evil.example/a/b?x=1, domain bad.example, email
 * phish@mail.example and ip 192.0.2.66. */
static int db_lookups(const char *thrt) {
    enrich_options_t opt;
    enrich_t *e = NULL;
    enrich_reader_t *r;
    const enrich_snap_t *s;
    enrich_result_t res;
    char err[256];
    char buf[CTI_URL_MAX];
    const char *out = NULL;
    size_t n;

    memset(&opt, 0, sizeof opt);
    opt.size = sizeof opt;
    opt.thrt_path = thrt;
    if (enrich_open(&e, &opt, err, sizeof err) != 0) {
        printf("  FAIL open %s: %s\n", thrt, err);
        return 1;
    }
    r = enrich_reader_new(e);
    s = enrich_reader_enter(r);

    n = cti_url_value("www.evil.example", 16, "/a/b?x=1", 8, buf, sizeof buf, &out);
    check(enrich_lookup_as(s, 0, ENRICH_TYPE_URL, out, n, &res) == 1 && (res.flags & ENRICH_R_THRT) &&
              (res.match_kind & ENRICH_M_KIND) == ENRICH_M_EXACT,
          "host + path finds the URL indicator");
    check(enrich_lookup_as(s, 0, ENRICH_TYPE_HOST, "www.evil.example", 16, &res) == 0,
          "the host alone does not find the URL indicator");

    n = cti_url_value("cdn.bad.example", 15, "/x.js", 5, buf, sizeof buf, &out);
    check(enrich_lookup_as(s, 0, ENRICH_TYPE_URL, out, n, &res) == 1 && (res.match_kind & ENRICH_M_VIA_URL) &&
              (res.match_kind & ENRICH_M_KIND) == ENRICH_M_PARENT,
          "a joined URL still finds the parent domain");

    n = cti_url_value("www.evil.example", 16, "/other", 6, buf, sizeof buf, &out);
    check(enrich_lookup_as(s, 0, ENRICH_TYPE_URL, out, n, &res) == 0, "another path on the host misses");

    check(enrich_lookup_as(s, 0, ENRICH_TYPE_EMAIL, "Phish@Mail.Example", 18, &res) == 1, "an email field matches");
    check(enrich_lookup_as(s, 0, ENRICH_TYPE_IP, "192.0.2.66", 10, &res) == 1, "an address field matches");
    check(enrich_lookup_as(s, 0, ENRICH_TYPE_IP, "bad.example", 11, &res) == 0,
          "an address field holding a name misses");
    check(enrich_lookup_as(s, 0, ENRICH_TYPE_AUTO, "bad.example", 11, &res) == 1,
          "a field with no role keeps the shape guess");

    enrich_reader_leave(r);
    enrich_reader_free(r);
    enrich_close(e);
    return 0;
}

int main(int argc, char **argv) {
    printf("cti_field\n");
    field_types();
    type_words();
    url_values();
    if (argc > 1) {
        printf("lookups against %s\n", argv[1]);
        if (db_lookups(argv[1]) != 0) failures++;
    }
    if (failures) {
        printf("%d check(s) failed\n", failures);
        return 1;
    }
    printf("all checks passed\n");
    return 0;
}
