# mmsigma: rsyslog glue on top of libsigma.
#
# Selection match, correlation, contrib JSON, and event-time live in
# libsigma (devel/libsigma). This directory is the rsyslog module only.
# An upstream rsyslog PR vendors libsigma sources into this directory
# (scripts/vendor-libsigma-into-rsyslog.sh) and compiles them in-tree.
#
# Products:
#  1. mmsigma.la, the rsyslog message-mod module.
#  2. test_ecs_derive, header-only ECS derive self-test (not libsigma).
# Engine tests run in the libsigma port.

pkglib_LTLIBRARIES = mmsigma.la

mmsigma_la_SOURCES = mmsigma.c mmsigma_atomic.h
# enrich.h (libenrich's thrt_logic.h) takes the hardware CRC32C path only
# under __SSE4_2__ / __ARM_FEATURE_CRC32, and warns otherwise. Pin the
# matching -march for the target CPUs (x86-64-v2 / ARMv8 with CRC), as
# mmenrich does. host_cpu is substituted by AC_CANONICAL_HOST.
mmsigma_archflags_amd64   = -march=x86-64-v2 -msse4.2
mmsigma_archflags_x86_64  = -march=x86-64-v2 -msse4.2
mmsigma_archflags_aarch64 = -march=armv8-a+crc
mmsigma_archflags_arm64   = -march=armv8-a+crc
MMSIGMA_ARCHFLAGS = $(mmsigma_archflags_@host_cpu@)
# -I../ecs_derive: shared ECS derived-field layer. The prevalence table is
# read through libenrich (pkg-config enrich). OpenSSL, when rsyslog is built
# with it, verifies signed artifacts (verifykey).
mmsigma_la_CPPFLAGS = $(RSRT_CFLAGS) $(PTHREADS_CFLAGS) $(JSON_C_CFLAGS) \
                      $(LIBLOGNORM_CFLAGS) $(LIBSIGMA_CFLAGS) $(LIBENRICH_CFLAGS) \
                      $(OPENSSL_CFLAGS) -I$(srcdir)/../ecs_derive
mmsigma_la_CFLAGS = $(AM_CFLAGS) $(MMSIGMA_ARCHFLAGS)
mmsigma_la_LDFLAGS = -module -avoid-version
# -lm: ecs_derive.h's DNS-entropy feature uses log2() in the module field
# resolver (mmnormalize/mmjsonparse declare -lm the same way).
mmsigma_la_LIBADD = $(JSON_C_LIBS) $(LIBLOGNORM_LIBS) $(LIBSIGMA_LIBS) $(LIBENRICH_LIBS) $(OPENSSL_LIBS) -lm

noinst_PROGRAMS = test_ecs_derive

# ECS derived-field layer self-test (SLICE + COMPUTED DGA/HTTP transforms + the
# ecs_derive_lookup resolver). The only standalone tool that includes
# ecs_derive.h; still libc-only at link (header-only; -lm for log2).
test_ecs_derive_SOURCES = test_ecs_derive.c
test_ecs_derive_CPPFLAGS = -I$(srcdir)/../ecs_derive
test_ecs_derive_CFLAGS = -O2 -Wall -Wextra
test_ecs_derive_LDADD = -lm

EXTRA_DIST = Makefile.dev
