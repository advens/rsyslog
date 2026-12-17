/* SPDX-License-Identifier: Apache-2.0 */

/* ecs_derive.h
 * ECS-native derived-field layer (header-only). Derives canonical Elastic
 * Common Schema sub-fields from a parsed primary field, the way an Elastic
 * ingest pipeline's URL and grok processors do, but inside the mmenrich C hot
 * path, once per event, with no liblognorm snapshot or ABI change.
 *
 * mmenrich emits the derived fields into $! so downstream consumers see the
 * same canonical field names. The transform set is declared by the X-macro
 * table in ecs_derive_table.def; keep the ECS_XF_* entries in sync there.
 *
 * Two transform kinds:
 *  - SLICE transforms (url.path, identity) return a zero-copy pointer INTO the
 *    borrowed source value, no allocation.
 *  - COMPUTED transforms (DGA numeric features: entropy, digit ratio, longest
 *    label, and the entropy and digit ratio of the registered label) format a
 *    small integer into a caller-provided scratch buffer. Scaled to integers
 *    (e.g. entropy x100) so the integer numeric matcher can threshold them
 *    from Sigma rules. Still allocation-free (caller owns the buffer).
 *
 * Copyright 2026 Advens.
 * Author: Jeremie Jourdin <jeremie.jourdin@advens.fr>
 *
 * This file is part of rsyslog.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *       http://www.apache.org/licenses/LICENSE-2.0
 *       -or-
 *       see COPYING.ASL20 in the source distribution
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#ifndef ECS_DERIVE_H
#define ECS_DERIVE_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h> /* the user-agent alias table, built once at startup */
#include <string.h>
#include <math.h> /* log2 for the DNS entropy feature */
#include <stdio.h> /* snprintf for computed-numeric transforms */

/* Scratch buffer a caller must provide for COMPUTED transforms. The longest
 * output is a user-agent product token of ECS_UA_TOKEN_MAX bytes and its NUL. */
#define ECS_DERIVE_BUFSZ 40

/* Transform ids. A row's transform decides how source -> derived is computed.
 * Names mirror the tokens used in ecs_derive_table.def. */
typedef enum {
    ECS_XF_IDENTITY = 0, /* derived == source verbatim (pure alias)               */
    ECS_XF_URL_PATH, /* path portion: source up to '?' (query) or '#' (frag)  */
    ECS_XF_LOWER, /* ASCII-lowercased copy (ECS mandates lowercase enums)  */
    ECS_XF_FW_DISPOSITION, /* vendor firewall verb -> ECS event.type allowed|denied */
    /* --- COMPUTED numeric DGA features (integer output into the caller buffer) --- */
    ECS_XF_DNS_ENTROPY, /* Shannon entropy of the name, bits/char x100            */
    ECS_XF_DNS_DIGIT_RATIO, /* digit fraction of the name x100 (0..100)            */
    ECS_XF_DNS_MAX_LABEL, /* length of the longest dot-separated label             */
    ECS_XF_DNS_DOMAIN_ENTROPY, /* entropy of the registered label, bits/char x100 */
    ECS_XF_DNS_DOMAIN_DIGIT_RATIO, /* digit fraction of the registered label x100 */
    /* --- COMPUTED HTTP structural features (integer output into the buffer) ---- */
    ECS_XF_URL_LENGTH, /* total URL length in bytes                          */
    ECS_XF_URL_PCT_COUNT, /* count of '%' (percent-encoding / obfuscation)      */
    ECS_XF_URL_SPECIAL_COUNT, /* count of injection metacharacters '"<>;()|` + NUL  */
    ECS_XF_URL_TRAVERSAL_COUNT, /* count of "../" and "..\\" path-traversal runs     */
    /* --- SLICE parts of an absolute URL (scheme://authority/path?query) -------- */
    ECS_XF_URL_SCHEME, /* scheme, without "://"                                 */
    ECS_XF_URL_DOMAIN, /* host; an IPv6 literal keeps its brackets              */
    ECS_XF_URL_PORT, /* port digits, only when the URL states one            */
    ECS_XF_URL_QUERY, /* text between '?' and '#', without the '?'            */
    ECS_XF_UA_FAMILY /* client family from the first product token        */
} ecs_derive_transform_t;

/* c * log2(c) for c = 0..255, so the entropy loop needs no log2 per
 * distinct byte. Each value is c * log2(c) computed in double precision. */
/* clang-format off */
static const double ecs__clog2c[256] = {
    0.0, 0.0, 2.0, 4.754887502163468,
    8.0, 11.60964047443681, 15.509775004326936, 19.651484454403228,
    24.0, 28.52932501298081, 33.219280948873624, 38.05374780501027,
    43.01955000865387, 48.105716335834195, 53.302968908806456, 58.60335893412778,
    64.0, 69.48686830125577, 75.05865002596161, 80.71062275542812,
    86.43856189774725, 92.23866587835397, 98.10749561002054, 104.0419249893113,
    110.03910001730775, 116.09640474436812, 122.21143267166839, 128.38196255841365,
    134.6059378176129, 140.88144885869957, 147.20671786825557, 153.58008562199313,
    160.0, 166.46500593882897, 172.97373660251154, 179.5249055930738,
    186.11730005192322, 192.74977452827116, 199.42124551085624, 206.1306865356277,
    212.8771237954945, 219.65963218934144, 226.47733175670794, 233.3293844521902,
    240.21499122004107, 247.13338933483536, 254.0838499786226, 261.06567602884894,
    268.0782000346155, 275.1207823616452, 282.1928094887362, 289.29369244054624,
    296.42286534333675, 303.57978409184955, 310.7639251168273, 317.9747842438563,
    325.2118756352258, 332.47473080739024, 339.76289771739914, 347.07593991234864,
    354.41343573651113, 361.7749775913361, 369.16017124398627, 376.56863518049477,
    384.0, 391.4539078468495, 398.93001187765793, 406.42797576067073,
    413.9474732050231, 421.4881875176937, 429.0498111861476, 436.6320454848324,
    444.23460010384645, 451.8571927982413, 459.4995490565423, 467.16140178719104,
    474.8424910217125, 482.54256363350737, 490.2613730712554, 497.99867910599113,
    505.754247590989, 513.5278502336546, 521.3192643786829, 529.1282728017948,
    536.9546635134159, 544.7982295717046, 552.6587689043804, 560.5360841388393,
    568.4299824400822, 576.3402753560094, 584.2667786696708, 592.2093122580814,
    600.1676999572452, 608.1417694330469, 616.1313520576979, 624.1362827914401,
    632.156400069231, 640.1915456921514, 648.2415647232904, 656.3063053878814,
    664.3856189774724, 672.4793597579312, 680.5873848810925, 688.7095542998715,
    696.8457306866735, 704.9957793549429, 713.1595681836991, 721.3369675449228,
    729.5278502336546, 737.7320914006849, 745.9495684877126, 754.1801611648618,
    762.4237512704516, 770.6802227529163, 778.9494616147805, 787.2313558586031,
    795.5257954347983, 803.8326721912583, 812.1518798246973, 820.4833138336453,
    828.8268714730223, 837.1824517102259, 845.5499551826722, 853.9292841567265,
    862.3203424879725, 870.7230355827609, 879.1372703609895, 887.562955220065,
    896.0, 904.4483159495998, 912.907815693699, 921.3784132014059,
    929.8600237553159, 938.3525639216582, 946.8559515213415, 955.3701056018622,
    963.8949464100461, 972.4303953655921, 980.9763750353874, 989.5328091085676,
    998.0996223722952, 1006.6767406882299, 1015.2640909696648, 1023.8616011593097,
    1032.469200207693, 1041.0868180521654, 1049.7143855964825, 1058.3518346909457,
    1066.9990981130845, 1075.656109548862, 1084.322803574382, 1092.9991156380868,
    1101.684982043425, 1110.3803399319759, 1119.0851272670147, 1127.7992828175068,
    1136.5227461425109, 1145.2554575759855, 1153.9973582119824, 1162.7483898902126,
    1171.508495181978, 1180.2776173764532, 1189.0557004673092, 1197.8426891396655,
    1206.6385287573657, 1215.4431653505596, 1224.2565456035895, 1233.0786168431666,
    1241.9093270268318, 1250.7486247316892, 1259.5964591434092, 1268.4527800454887,
    1277.3175378087608, 1286.1906833811533, 1295.0721682776787, 1303.9619445706576,
    1312.8599648801644, 1321.7661823646906, 1330.6805507120189, 1339.603024130302,
    1348.5335573393415, 1357.4721055620603, 1366.4186245161627, 1375.37307040598,
    1384.3353999144904, 1393.3055701955177, 1402.2835388660937, 1411.269263998988,
    1420.2627041153958, 1429.2638181777827, 1438.2725655828801, 1447.288906154828,
    1456.312800138462, 1465.3442081927396, 1474.3830913843028, 1483.4294111811741,
    1492.4831294465807, 1501.544208432906, 1510.6126107757627, 1519.6882994881862,
    1528.7712379549448, 1537.8613899269646, 1546.9587195158624, 1556.0631911885907,
    1565.174769762185, 1574.2934203986165, 1583.419108599743, 1592.5518002023603,
    1601.691461373347, 1610.8380586049045, 1619.9915587098858, 1629.151928817216,
    1638.3191363673982, 1647.4931491081036, 1656.6739350898456, 1665.861462661734,
    1675.0557004673092, 1684.2566174404521, 1693.4641828013698, 1702.678366052657,
    1711.899136975425, 1721.1264656255064, 1730.3603223297237, 1739.600677682228,
    1748.8475025409032, 1758.1007680238333, 1767.3604455058326, 1776.6265066150377,
    1785.898923229561, 1795.1776674742, 1804.4627117172063, 1813.7540285671091,
    1823.0515908695966, 1832.3553717044474, 1841.6653443825167, 1850.981482442775,
    1860.3037596493946, 1869.6321499888875, 1878.9666276672906, 1888.307167107399,
    1897.6537429460445, 1907.006330031421, 1916.3649034204518, 1925.7294383762048,
    1935.0999103653444, 1944.4762950556299, 1953.858568313453, 1963.2467062014155,
    1972.640684975945, 1982.040481084952, 1991.4460711655217, 2000.8574320416437,
    2010.274540721979, 2019.6973743976605, 2029.12591044013, 2038.5601263990088,
};
/* clang-format on */

static inline __attribute__((always_inline)) double ecs__clog2c_of(size_t c) {
    return c < 256 ? ecs__clog2c[c] : (double)c * log2((double)c);
}

/* Shannon entropy (bits per char) of a byte string, scaled x100 to an integer.
 * With counts c over n bytes, H = log2(n) - sum(c * log2(c)) / n: one log2
 * per call, and the sum runs over the distinct bytes in the order they first
 * appear. A string under 256 bytes, which every DNS name is, counts in bytes,
 * so the counters take 256 bytes to clear. Generated (DGA) names score high. */
static inline __attribute__((always_inline)) long ecs__shannon_x100(const char *s, size_t n) {
    unsigned char seen[256];
    size_t k = 0;
    double acc = 0.0, h;
    if (n == 0) return 0;
    if (n < 256) {
        unsigned char cnt[256];
        memset(cnt, 0, sizeof cnt);
        for (size_t i = 0; i < n; i++) {
            unsigned char c = (unsigned char)s[i];
            if (cnt[c]++ == 0) seen[k++] = c;
        }
        for (size_t j = 0; j < k; j++) acc += ecs__clog2c[cnt[seen[j]]];
    } else {
        size_t cnt[256];
        memset(cnt, 0, sizeof cnt);
        for (size_t i = 0; i < n; i++) {
            unsigned char c = (unsigned char)s[i];
            if (cnt[c]++ == 0) seen[k++] = c;
        }
        for (size_t j = 0; j < k; j++) acc += ecs__clog2c_of(cnt[seen[j]]);
    }
    h = log2((double)n) - acc / (double)n;
    return (long)(h * 100.0 + 0.5);
}

/* Injection metacharacters: chars that carry SQLi/XSS/command-injection syntax
 * yet are RARE, unencoded, in benign URLs. Deliberately EXCLUDES URL-structural
 * chars (& = + / . - _ % : ? #) so ordinary query strings score ~0. A raw NUL
 * in a URL is always an evasion/smuggling attempt, so it counts too. */
static inline __attribute__((always_inline)) int ecs__is_injection_char(unsigned char c) {
    switch (c) {
        case '\'':
        case '"':
        case '<':
        case '>':
        case ';':
        case '(':
        case ')':
        case '|':
        case '`':
        case '\0':
            return 1;
        default:
            return 0;
    }
}

typedef struct {
    const char *derived; /* ECS field produced, e.g. "url.path"     */
    const char *source; /* ECS field read,     e.g. "url.original" */
    int transform; /* ecs_derive_transform_t                  */
} ecs_derive_entry_t;

/* The table, materialized from the shared .def. */
static const ecs_derive_entry_t ecs_derive_table[] = {
#define ECS_DERIVE(d, s, t) {d, s, t},
#include "ecs_derive_table.def"
#undef ECS_DERIVE
};
#define ECS_DERIVE_COUNT (sizeof(ecs_derive_table) / sizeof(ecs_derive_table[0]))

/* Some DNS server debug logs write a query name in wire form: each label
 * is preceded by its length in parentheses, and (0) ends the name, as in
 * (3)www(7)example(3)com(0). The DNS features describe the name, not its
 * encoding. Measured on the wire form, the length markers add digits and
 * parentheses to every name, which raises its entropy and digit ratio, and
 * the longest label spans the whole name. ecs__dns_wire_decode writes the
 * dotted name (www.example.com) into dst and returns its length. It returns
 * 0 for a value that is not well-formed wire form, or that decodes to more
 * than a DNS name holds, and the caller then measures the value as written. */
#define ECS_DNS_NAME_MAX 255
#define ECS_DNS_LABEL_MAX 63

/* Helpers are either forced inline (small, or called from one place in the
 * transform switch) or plain static (rarely reached). None is a plain
 * inline: rsyslog builds with gcc -Winline -Werror, and gcc may refuse to
 * inline a large helper. */
static __attribute__((unused)) size_t ecs__dns_wire_decode_labels(const char *s, size_t n, char *dst, size_t cap) {
    size_t i = 0, o = 0;
    while (i < n) {
        size_t len = 0, digits = 0;
        if (s[i] != '(') return 0;
        i++;
        while (i < n && digits < 3 && s[i] >= '0' && s[i] <= '9') {
            len = len * 10 + (size_t)(s[i] - '0');
            i++;
            digits++;
        }
        if (digits == 0 || i >= n || s[i] != ')') return 0;
        i++;
        if (len == 0) return i == n ? o : 0; /* (0) ends the name */
        if (len > ECS_DNS_LABEL_MAX || len > n - i) return 0;
        if (o > 0) {
            if (o >= cap) return 0;
            dst[o++] = '.';
        }
        if (len > cap - o) return 0;
        memcpy(dst + o, s + i, len);
        o += len;
        i += len;
    }
    return o; /* the terminator was cut off: the labels are still whole */
}

/* The first-byte test stays inline: most names are not in wire form. */
static inline __attribute__((always_inline)) size_t ecs__dns_wire_decode(const char *s,
                                                                         size_t n,
                                                                         char *dst,
                                                                         size_t cap) {
    if (n < 3 || s[0] != '(') return 0;
    return ecs__dns_wire_decode_labels(s, n, dst, cap);
}

/* Two-letter country-code TLDs often register names one level down, under
 * one of these second-level labels (example.co.uk, example.com.au). This is
 * the common set, not the public suffix list: under a suffix missing here the
 * registered label found is the second-level one, which is short and plain,
 * so a miss costs a detection, never a false alert. */
static inline __attribute__((always_inline)) int ecs__dns_cc_second_level(const char *s, size_t n) {
    static const char *const sld[] = {"ac",   "asso", "co", "com", "edu", "go", "gob",
                                      "gouv", "gov",  "ne", "net", "nom", "or", "org"};
    for (size_t k = 0; k < sizeof sld / sizeof sld[0]; k++) {
        size_t i = 0;
        if (strlen(sld[k]) != n) continue;
        while (i < n && (s[i] | 0x20) == sld[k][i]) i++;
        if (i == n) return 1;
    }
    return 0;
}

/* The label a name is registered under: example in www.example.com and in
 * www.example.co.uk. A DGA randomizes this label. Content networks and
 * telemetry put their random-looking parts in subdomains of a plain one, so
 * measuring this label alone separates the two. Empty labels (a trailing or
 * doubled dot) are skipped. A one-label name is its own registered label.
 * Sets (*off,*len) within s and returns 1, or returns 0 when s has no label. */
static inline __attribute__((always_inline)) int ecs__dns_registered_label(const char *s,
                                                                           size_t n,
                                                                           size_t *off,
                                                                           size_t *len) {
    size_t start[3], size[3], i = n;
    int k = 0, pick;
    while (i > 0 && k < 3) {
        size_t end;
        while (i > 0 && s[i - 1] == '.') i--;
        end = i;
        while (i > 0 && s[i - 1] != '.') i--;
        if (end > i) {
            start[k] = i;
            size[k] = end - i;
            k++;
        }
    }
    if (k == 0) return 0;
    pick = k >= 2 ? 1 : 0;
    if (k == 3 && size[0] == 2 && ecs__dns_cc_second_level(s + start[1], size[1])) pick = 2;
    *off = start[pick];
    *len = size[pick];
    return 1;
}

/* The parts of an absolute URL, as offsets into the value. An absolute URL
 * starts with an RFC 3986 scheme and "://". The authority runs to the first
 * '/', '?' or '#'. User information, up to the last '@' in the authority, is
 * skipped and never returned. The host is a bracketed IPv6 literal or a name
 * of 1 to 253 bytes without spaces, controls or brackets; a port is 1 to 5
 * digits up to 65535, and an empty port is no port. */
#define ECS_URL_SCHEME_MAX 32
#define ECS_URL_HOST_MAX 253
#define ECS_URL_IPV6_MAX 64

typedef struct {
    size_t scheme_len;
    size_t host_off, host_len;
    size_t port_off, port_len; /* port_len 0: no port stated */
    size_t path_off; /* first byte after the authority */
} ecs_url_parts_t;

/* Byte classes for the URL parse: one load per byte instead of a chain of
 * comparisons. */
#define ECS_URLC_SCHEME 1u /* letter, digit, '+', '-', '.' */
#define ECS_URLC_AEND 2u /* '/', '?', '#': the authority ends */
#define ECS_URLC_HOSTBAD 4u /* control, space, DEL, '[', ']', '\\' */
#define ECS_URLC_IPV6 8u /* letter, digit, ':', '.', '%' */
/* clang-format off */
static const unsigned char ecs__urlc[256] = {
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 0, 0, 2, 0, 8, 0, 0, 0, 0, 0, 1, 0, 1, 9, 2,
    9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 8, 0, 0, 0, 0, 2,
    0, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
    9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 4, 4, 4, 0, 0,
    0, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
    9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 0, 0, 0, 0, 4,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
};
/* clang-format on */

/* 1: (s,n) starts with "scheme://". Says nothing about the authority. */
static inline __attribute__((always_inline)) int ecs__url_has_scheme(const char *s, size_t n, size_t *scheme_len) {
    size_t i, lim;
    if (n == 0 || !((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z'))) return 0;
    lim = n < ECS_URL_SCHEME_MAX + 1 ? n : ECS_URL_SCHEME_MAX + 1;
    for (i = 1; i < lim && (ecs__urlc[(unsigned char)s[i]] & ECS_URLC_SCHEME); i++);
    if (i >= lim || i + 3 > n || s[i] != ':' || s[i + 1] != '/' || s[i + 2] != '/') return 0;
    *scheme_len = i;
    return 1;
}

/* (s,n) is an absolute URL whose scheme is scheme_len bytes long.
 * 1 and *p filled: the authority is well-formed. 0: it is malformed.
 * ecs_derive_apply calls it from one place, so it is forced inline. */
static inline __attribute__((always_inline)) int ecs__url_authority(const char *s,
                                                                    size_t n,
                                                                    size_t scheme_len,
                                                                    ecs_url_parts_t *p) {
    size_t a, end, h, i;
    p->scheme_len = scheme_len;
    a = scheme_len + 3;
    /* One scan finds the end of the authority and the last '@' in it. */
    h = a;
    for (end = a; end < n; end++) {
        unsigned char c = (unsigned char)s[end];
        if (ecs__urlc[c] & ECS_URLC_AEND) break;
        if (c == '@') h = end + 1;
    }
    p->port_off = p->port_len = 0;
    p->path_off = end;
    if (h < end && s[h] == '[') {
        for (i = h + 1; i < end && s[i] != ']'; i++)
            if (!(ecs__urlc[(unsigned char)s[i]] & ECS_URLC_IPV6)) return 0;
        if (i >= end || i == h + 1 || i + 1 - h > ECS_URL_IPV6_MAX) return 0;
        p->host_off = h;
        p->host_len = i + 1 - h;
        i++;
    } else {
        for (i = h; i < end && s[i] != ':'; i++)
            if (ecs__urlc[(unsigned char)s[i]] & ECS_URLC_HOSTBAD) return 0;
        if (i == h || i - h > ECS_URL_HOST_MAX) return 0;
        p->host_off = h;
        p->host_len = i - h;
    }
    if (i < end) {
        unsigned long port = 0;
        if (s[i] != ':') return 0;
        i++;
        if (end - i > 5) return 0;
        p->port_off = i;
        for (; i < end; i++) {
            if (s[i] < '0' || s[i] > '9') return 0;
            port = port * 10 + (unsigned long)(s[i] - '0');
        }
        if (port > 65535) return 0;
        p->port_len = end - p->port_off;
    }
    return 1;
}

/* user_agent.name: the client family, read from the first product token of
 * user_agent.original (RFC 9110: the bytes before the first '/' or blank),
 * ASCII-lowercased.
 *  - "mozilla" is a browser: the product tokens after it name it, checked
 *    in a fixed order (Edg, OPR, Chrome, Firefox, Safari), so a Chrome UA
 *    that also says Safari is chrome. None of them gives "browser".
 *  - An empty value, or "-" (a web server's mark for no header), is "empty".
 *  - Any other token is looked up in the alias table (python-requests is
 *    python, zgrab is scanner); a token not in it is its own family, cut to
 *    ECS_UA_TOKEN_MAX bytes at a character boundary, so an unknown tool still
 *    counts as one family.
 * The alias table is read from a file at startup (ecs_ua_aliases_new/_add,
 * then ecs_ua_aliases_use) and only read while events run. */
#define ECS_UA_TOKEN_MAX 32

typedef struct {
    uint32_t hash;
    uint8_t key_len; /* 0: an empty slot */
    uint8_t family_len;
    char key[ECS_UA_TOKEN_MAX];
    char family[ECS_UA_TOKEN_MAX + 1];
} ecs_ua_alias_t;

typedef struct {
    uint32_t mask; /* slot count - 1; the count is a power of two */
    uint32_t count;
    ecs_ua_alias_t *slot;
} ecs_ua_aliases_t;

/* The table this translation unit's ECS_XF_UA_FAMILY reads. NULL: no alias,
 * every token is its own family. */
static __attribute__((unused)) const ecs_ua_aliases_t *ecs__ua_aliases;

static inline __attribute__((always_inline)) unsigned char ecs__ascii_lower(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c - 'A' + 'a') : c;
}

#define ECS_UA_FNV_BASIS 2166136261u
#define ECS_UA_FNV_PRIME 16777619u

/* A table with room for n aliases, at most half full. NULL on overflow or
 * when memory runs out. */
static __attribute__((unused)) ecs_ua_aliases_t *ecs_ua_aliases_new(size_t n) {
    ecs_ua_aliases_t *t;
    size_t slots = 16;
    if (n > 65536) return NULL;
    while (slots < 2 * n) slots <<= 1;
    t = (ecs_ua_aliases_t *)calloc(1, sizeof *t);
    if (t == NULL) return NULL;
    t->slot = (ecs_ua_alias_t *)calloc(slots, sizeof *t->slot);
    if (t->slot == NULL) {
        free(t);
        return NULL;
    }
    t->mask = (uint32_t)(slots - 1);
    return t;
}

static __attribute__((unused)) void ecs_ua_aliases_free(ecs_ua_aliases_t *t) {
    if (t == NULL) return;
    free(t->slot);
    free(t);
}

/* Map the product token key to family. Both are 1 to ECS_UA_TOKEN_MAX
 * printable ASCII bytes, and key holds no '/' or blank; both are stored
 * lowercased. 0 on success, -1 for an invalid pair, -2 for a key already
 * mapped, -3 when the table is half full. */
static __attribute__((unused)) int ecs_ua_aliases_add(
    ecs_ua_aliases_t *t, const char *key, size_t klen, const char *family, size_t flen) {
    ecs_ua_alias_t e;
    uint32_t i;
    if (t == NULL || key == NULL || family == NULL) return -1;
    if (klen == 0 || klen > ECS_UA_TOKEN_MAX || flen == 0 || flen > ECS_UA_TOKEN_MAX) return -1;
    memset(&e, 0, sizeof e);
    e.hash = ECS_UA_FNV_BASIS;
    for (size_t k = 0; k < klen; k++) {
        unsigned char c = (unsigned char)key[k];
        if (c <= ' ' || c >= 0x7f || c == '/') return -1;
        c = ecs__ascii_lower(c);
        e.key[k] = (char)c;
        e.hash = (e.hash ^ c) * ECS_UA_FNV_PRIME;
    }
    for (size_t k = 0; k < flen; k++) {
        unsigned char c = (unsigned char)family[k];
        if (c < ' ' || c >= 0x7f) return -1;
        e.family[k] = (char)ecs__ascii_lower(c);
    }
    e.key_len = (uint8_t)klen;
    e.family_len = (uint8_t)flen;
    if (2 * ((size_t)t->count + 1) > (size_t)t->mask + 1) return -3;
    for (i = e.hash & t->mask;; i = (i + 1) & t->mask) {
        ecs_ua_alias_t *s = &t->slot[i];
        if (s->key_len == 0) {
            *s = e;
            t->count++;
            return 0;
        }
        if (s->hash == e.hash && s->key_len == klen && memcmp(s->key, e.key, klen) == 0) return -2;
    }
}

/* Make t the table this translation unit reads. Call it before events run,
 * or while none runs; the caller keeps t alive until it installs another. */
static __attribute__((unused)) void ecs_ua_aliases_use(const ecs_ua_aliases_t *t) {
    ecs__ua_aliases = t;
}

static inline __attribute__((always_inline)) int ecs__ieq(const char *s, const char *lower, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (ecs__ascii_lower((unsigned char)s[i]) != (unsigned char)lower[i]) return 0;
    return 1;
}

/* The browser a "Mozilla/..." UA names, from the product tokens after it,
 * in one pass. */
static __attribute__((unused)) int ecs__ua_browser(const char *s, size_t n, const char **out, size_t *out_len) {
    static const struct {
        const char *name;
        size_t len;
    } fam[] = {{"edge", 4}, {"opera", 5}, {"chrome", 6}, {"firefox", 7}, {"safari", 6}, {"browser", 7}};
    size_t start = 0;
    int best = 5;
    for (size_t i = 0; i < n && best > 0; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '/') {
            size_t len = i - start;
            int k = -1;
            if (len == 3)
                k = ecs__ieq(s + start, "edg", 3) ? 0 : ecs__ieq(s + start, "opr", 3) ? 1 : -1;
            else if (len == 6)
                k = ecs__ieq(s + start, "chrome", 6) ? 2 : ecs__ieq(s + start, "safari", 6) ? 4 : -1;
            else if (len == 7)
                k = ecs__ieq(s + start, "firefox", 7) ? 3 : -1;
            if (k >= 0 && k < best) best = k;
            start = i + 1;
        } else if (c == ' ' || c == '\t' || c == '(' || c == ')' || c == ';' || c == ',') {
            start = i + 1;
        }
    }
    *out = fam[best].name;
    *out_len = fam[best].len;
    return 1;
}

static __attribute__((unused)) int ecs__ua_family(
    const char *val, size_t vlen, const char **out, size_t *out_len, char *buf, size_t bufcap) {
    const ecs_ua_aliases_t *t = ecs__ua_aliases;
    size_t i = 0, tok, n;
    uint32_t h = ECS_UA_FNV_BASIS;
    while (i < vlen && (val[i] == ' ' || val[i] == '\t')) i++;
    if (i == vlen || (vlen - i == 1 && val[i] == '-')) {
        *out = "empty";
        *out_len = 5;
        return 1;
    }
    if (bufcap <= ECS_UA_TOKEN_MAX) return 0;
    tok = i;
    for (; i < vlen; i++) {
        unsigned char c = (unsigned char)val[i];
        if (c == '/' || c == ' ' || c == '\t') break;
        c = ecs__ascii_lower(c);
        if (i - tok < ECS_UA_TOKEN_MAX) buf[i - tok] = (char)c;
        h = (h ^ c) * ECS_UA_FNV_PRIME;
    }
    n = i - tok;
    if (n == 0) return 0;
    if (n == 7 && memcmp(buf, "mozilla", 7) == 0) return ecs__ua_browser(val + i, vlen - i, out, out_len);
    if (t != NULL && n <= ECS_UA_TOKEN_MAX) {
        for (uint32_t j = h & t->mask;; j = (j + 1) & t->mask) {
            const ecs_ua_alias_t *a = &t->slot[j];
            if (a->key_len == 0) break;
            if (a->hash == h && a->key_len == n && memcmp(a->key, buf, n) == 0) {
                *out = a->family;
                *out_len = a->family_len;
                return 1;
            }
        }
    }
    if (n > ECS_UA_TOKEN_MAX) {
        /* Cut before a UTF-8 character the limit would split. */
        n = ECS_UA_TOKEN_MAX;
        while (n > 0 && ((unsigned char)val[tok + n] & 0xC0) == 0x80) n--;
        if (n == 0) return 0;
    }
    buf[n] = '\0';
    *out = buf;
    *out_len = n;
    return 1;
}

/* Apply one transform to a borrowed source value (val,vlen). SLICE transforms
 * set (*out,*out_len) to a borrowed slice of `val`, or of a static string;
 * COMPUTED transforms format an integer into `buf` (>= ECS_DERIVE_BUFSZ) and
 * point *out there. Returns 1 on success, 0 for an unknown transform id or
 * when the value holds nothing to derive. */
static inline __attribute__((always_inline)) int ecs_derive_apply(
    int xf, const char *val, size_t vlen, const char **out, size_t *out_len, char *buf, size_t bufcap) {
    switch (xf) {
        case ECS_XF_URL_PATH:
        case ECS_XF_URL_SCHEME:
        case ECS_XF_URL_DOMAIN:
        case ECS_XF_URL_PORT:
        case ECS_XF_URL_QUERY: {
            /* One parse site for every URL transform, so the authority parser
             * is inlined once. A malformed absolute URL derives nothing. */
            ecs_url_parts_t up;
            size_t sl, i, q, e, start = 0, n = vlen;
            int absolute = ecs__url_has_scheme(val, vlen, &sl);
            if (absolute) {
                if (!ecs__url_authority(val, vlen, sl, &up)) return 0;
            } else if (xf != ECS_XF_URL_PATH && xf != ECS_XF_URL_QUERY) {
                return 0;
            }
            switch (xf) {
                case ECS_XF_URL_SCHEME:
                    *out = val;
                    *out_len = up.scheme_len;
                    return 1;
                case ECS_XF_URL_DOMAIN:
                    *out = val + up.host_off;
                    *out_len = up.host_len;
                    return 1;
                case ECS_XF_URL_PORT:
                    if (up.port_len == 0) return 0;
                    *out = val + up.port_off;
                    *out_len = up.port_len;
                    return 1;
                case ECS_XF_URL_PATH:
                    /* A path-only value is its own path. An absolute URL's
                     * path starts after the authority, and is "/" when the
                     * URL has none. */
                    if (absolute) start = up.path_off;
                    for (i = start; i < vlen; i++) {
                        if (val[i] == '?' || val[i] == '#') {
                            n = i;
                            break;
                        }
                    }
                    if (start > 0 && n == start) {
                        *out = "/";
                        *out_len = 1;
                        return 1;
                    }
                    *out = val + start;
                    *out_len = n - start;
                    return 1;
                default:
                    /* The first '?' starts the query in a path-only value and
                     * in an absolute URL alike: the scheme and the authority
                     * hold none. */
                    for (q = 0; q < vlen && val[q] != '?' && val[q] != '#'; q++);
                    if (q >= vlen || val[q] != '?') return 0;
                    q++;
                    for (e = q; e < vlen && val[e] != '#'; e++);
                    if (e == q) return 0;
                    *out = val + q;
                    *out_len = e - q;
                    return 1;
            }
        }
        case ECS_XF_IDENTITY:
            *out = val;
            *out_len = vlen;
            return 1;
        case ECS_XF_FW_DISPOSITION: {
            /* Every firewall names the same two outcomes differently: pf says
             * pass/block, iptables ACCEPT/DROP, others allow/deny/reject. ECS
             * already has the normalized field for this (event.type), so map the
             * vendor verb once here rather than teaching every detection rule
             * every vendor's vocabulary.
             *
             * Translation verbs (nat, rdr) are deliberately NOT mapped: pf logs
             * a nat record AND a pass record for the same flow, so mapping both
             * to "allowed" would double-fire every allow rule. Anything
             * unrecognised returns 0: an absent event.type does not match,
             * whereas guessing could invert a rule's meaning. */
            static const struct {
                const char *verb;
                const char *type;
            } fwmap[] = {
                {"pass", "allowed"},    {"accept", "allowed"}, {"allow", "allowed"},  {"permit", "allowed"},
                {"allowed", "allowed"}, {"block", "denied"},   {"drop", "denied"},    {"deny", "denied"},
                {"reject", "denied"},   {"denied", "denied"},  {"blocked", "denied"},
            };
            char low[16];
            if (vlen == 0 || vlen >= sizeof low) return 0;
            for (size_t i = 0; i < vlen; i++) {
                unsigned char c = (unsigned char)val[i];
                low[i] = (char)((c >= 'A' && c <= 'Z') ? (c - 'A' + 'a') : c);
            }
            low[vlen] = '\0';
            for (size_t i = 0; i < sizeof fwmap / sizeof fwmap[0]; i++) {
                if (strcmp(low, fwmap[i].verb) == 0) {
                    /* static storage: borrowed like a SLICE, consumes no buf */
                    *out = fwmap[i].type;
                    *out_len = strlen(fwmap[i].type);
                    return 1;
                }
            }
            (void)buf;
            (void)bufcap;
            return 0;
        }
        case ECS_XF_LOWER: {
            /* ECS defines network.transport / network.protocol as lowercase
             * enums, and Suricata eve emits proto uppercase ("TCP"). Aliasing
             * verbatim would make `network.transport: tcp` miss every eve
             * event, so case-fold rather than copy. Fail closed on a value too
             * long for the scratch buffer: a truncated protocol token could
             * match the wrong rule, whereas an absent field simply does not
             * match. */
            if (vlen >= bufcap) return 0;
            for (size_t i = 0; i < vlen; i++) {
                unsigned char c = (unsigned char)val[i];
                buf[i] = (char)((c >= 'A' && c <= 'Z') ? (c - 'A' + 'a') : c);
            }
            buf[vlen] = '\0';
            *out = buf;
            *out_len = vlen;
            return 1;
        }
        case ECS_XF_DNS_ENTROPY: {
            /* The dotted name lives in this case's own buffer, which a
             * COMPUTED result never points into. */
            char dnsname[ECS_DNS_NAME_MAX];
            size_t dl = ecs__dns_wire_decode(val, vlen, dnsname, sizeof dnsname);
            long v = dl > 0 ? ecs__shannon_x100(dnsname, dl) : ecs__shannon_x100(val, vlen);
            int n = snprintf(buf, bufcap, "%ld", v);
            if (n < 0 || (size_t)n >= bufcap) return 0;
            *out = buf;
            *out_len = (size_t)n;
            return 1;
        }
        case ECS_XF_DNS_DIGIT_RATIO: {
            char dnsname[ECS_DNS_NAME_MAX];
            size_t dl = ecs__dns_wire_decode(val, vlen, dnsname, sizeof dnsname);
            const char *name = dl > 0 ? dnsname : val;
            size_t nlen = dl > 0 ? dl : vlen;
            size_t digits = 0;
            long v;
            int n;
            for (size_t i = 0; i < nlen; i++)
                if (name[i] >= '0' && name[i] <= '9') digits++;
            v = nlen ? (long)((digits * 100 + nlen / 2) / nlen) : 0;
            n = snprintf(buf, bufcap, "%ld", v);
            if (n < 0 || (size_t)n >= bufcap) return 0;
            *out = buf;
            *out_len = (size_t)n;
            return 1;
        }
        case ECS_XF_DNS_MAX_LABEL: {
            char dnsname[ECS_DNS_NAME_MAX];
            size_t dl = ecs__dns_wire_decode(val, vlen, dnsname, sizeof dnsname);
            const char *name = dl > 0 ? dnsname : val;
            size_t nlen = dl > 0 ? dl : vlen;
            size_t maxlen = 0, cur = 0;
            int n;
            for (size_t i = 0; i < nlen; i++) {
                if (name[i] == '.') {
                    cur = 0;
                } else if (++cur > maxlen) {
                    maxlen = cur;
                }
            }
            n = snprintf(buf, bufcap, "%zu", maxlen);
            if (n < 0 || (size_t)n >= bufcap) return 0;
            *out = buf;
            *out_len = (size_t)n;
            return 1;
        }
        case ECS_XF_DNS_DOMAIN_ENTROPY:
        case ECS_XF_DNS_DOMAIN_DIGIT_RATIO: {
            char dnsname[ECS_DNS_NAME_MAX];
            size_t dl = ecs__dns_wire_decode(val, vlen, dnsname, sizeof dnsname);
            const char *name = dl > 0 ? dnsname : val;
            size_t off = 0, llen = 0;
            long v = 0;
            int n;
            if (ecs__dns_registered_label(name, dl > 0 ? dl : vlen, &off, &llen)) {
                if (xf == ECS_XF_DNS_DOMAIN_ENTROPY) {
                    v = ecs__shannon_x100(name + off, llen);
                } else {
                    size_t digits = 0;
                    for (size_t i = 0; i < llen; i++)
                        if (name[off + i] >= '0' && name[off + i] <= '9') digits++;
                    v = (long)((digits * 100 + llen / 2) / llen);
                }
            }
            n = snprintf(buf, bufcap, "%ld", v);
            if (n < 0 || (size_t)n >= bufcap) return 0;
            *out = buf;
            *out_len = (size_t)n;
            return 1;
        }
        case ECS_XF_URL_LENGTH: {
            int n = snprintf(buf, bufcap, "%zu", vlen);
            if (n < 0 || (size_t)n >= bufcap) return 0;
            *out = buf;
            *out_len = (size_t)n;
            return 1;
        }
        case ECS_XF_URL_PCT_COUNT: {
            size_t c = 0;
            int n;
            for (size_t i = 0; i < vlen; i++)
                if (val[i] == '%') c++;
            n = snprintf(buf, bufcap, "%zu", c);
            if (n < 0 || (size_t)n >= bufcap) return 0;
            *out = buf;
            *out_len = (size_t)n;
            return 1;
        }
        case ECS_XF_URL_SPECIAL_COUNT: {
            size_t c = 0;
            int n;
            for (size_t i = 0; i < vlen; i++)
                if (ecs__is_injection_char((unsigned char)val[i])) c++;
            n = snprintf(buf, bufcap, "%zu", c);
            if (n < 0 || (size_t)n >= bufcap) return 0;
            *out = buf;
            *out_len = (size_t)n;
            return 1;
        }
        case ECS_XF_URL_TRAVERSAL_COUNT: {
            size_t c = 0;
            int n;
            /* count "../" and "..\" runs; i+2 stays in-bounds since i+2 < vlen */
            for (size_t i = 0; i + 2 < vlen; i++) {
                if (val[i] == '.' && val[i + 1] == '.' && (val[i + 2] == '/' || val[i + 2] == '\\')) c++;
            }
            n = snprintf(buf, bufcap, "%zu", c);
            if (n < 0 || (size_t)n >= bufcap) return 0;
            *out = buf;
            *out_len = (size_t)n;
            return 1;
        }
        case ECS_XF_UA_FAMILY:
            return ecs__ua_family(val, vlen, out, out_len, buf, bufcap);
        default:
            return 0;
    }
}

/* Source-field reader injected by each call site (wraps the turbo snapshot).
 * Must return 1 and set (*val,*vlen) when `name` is present, 0 otherwise. */
typedef int (*ecs_src_get_fn)(void *ctx, const char *name, const char **val, size_t *vlen);

/* Resolve a DERIVED field by name. If `name` is a table row whose source field
 * resolves via `get`, applies the transform and returns 1 with a borrowed
 * (*out,*out_len). Returns 0 if `name` is not derived or its source is absent. */
static inline __attribute__((always_inline)) int ecs_derive_lookup(
    const char *name, ecs_src_get_fn get, void *ctx, const char **out, size_t *out_len, char *buf, size_t bufcap) {
    for (size_t i = 0; i < ECS_DERIVE_COUNT; i++) {
        const ecs_derive_entry_t *e = &ecs_derive_table[i];
        const char *sval;
        size_t slen;
        if (strcmp(name, e->derived) != 0) continue;
        sval = NULL;
        slen = 0;
        if (!get(ctx, e->source, &sval, &slen) || sval == NULL) return 0;
        return ecs_derive_apply(e->transform, sval, slen, out, out_len, buf, bufcap);
    }
    return 0;
}

/* Bang-path of the ECS object GeoIP should stamp for a mapping turbo_key.
 *
 * ECS dotted keys: "source.ip" -> "!source".
 * CEF scalars: "src"/"dst" (Vectra) and "srcip"/"dstip". A key with no dot
 * and no CEF alias keeps its own name.
 *
 * Returns 1 on success, 0 if the output buffer is too small. */
static inline int ecs_geo_base(const char *turbo_key, char *out, size_t out_sz) {
    const char *last_dot;
    const char *base;
    size_t base_len;
    size_t j;
    if (turbo_key == NULL || out == NULL || out_sz < 3) return 0;
    last_dot = strrchr(turbo_key, '.');
    base = turbo_key;

    if (last_dot != NULL) {
        base_len = (size_t)(last_dot - turbo_key);
    } else if (strcmp(turbo_key, "src") == 0 || strcmp(turbo_key, "srcip") == 0) {
        /* CEF / ISA / vendor scalars (Vectra src=, Palo srcip=). */
        if (out_sz < 8) return 0;
        memcpy(out, "!source", 8);
        return 1;
    } else if (strcmp(turbo_key, "dst") == 0 || strcmp(turbo_key, "dstip") == 0) {
        if (out_sz < 13) return 0;
        memcpy(out, "!destination", 13);
        return 1;
    } else {
        base = NULL;
        base_len = 0;
        for (size_t i = 0; i < ECS_DERIVE_COUNT; i++) {
            const ecs_derive_entry_t *e = &ecs_derive_table[i];
            const char *ddot;
            if (strcmp(e->source, turbo_key) != 0) continue;
            ddot = strrchr(e->derived, '.');
            if (ddot == NULL || strcmp(ddot + 1, "ip") != 0) continue;
            base = e->derived;
            base_len = (size_t)(ddot - e->derived);
            break;
        }
        if (base == NULL) {
            base = turbo_key;
            base_len = strlen(turbo_key);
        }
    }

    if (base_len == 0 || base_len + 2 > out_sz) return 0;
    out[0] = '!';
    j = 1;
    for (size_t i = 0; i < base_len && j < out_sz - 1; i++) out[j++] = (base[i] == '.') ? '!' : base[i];
    out[j] = '\0';
    return 1;
}

#endif /* ECS_DERIVE_H */
