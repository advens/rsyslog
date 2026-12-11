#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# Copyright 2026 Rainer Gerhards and Adiscon GmbH.
#
# A json-typed parser keeps a number in its source spelling (a fraction, a
# negative value) as a RAW_JSON span. A bare number has no closing
# delimiter, so the turbo materializer must end the parse at the end of the
# span; otherwise the member is stored as a string and 1.5 becomes "1.5".
#
# Oracle: the $! tree keeps the JSON type of every member.
. "${srcdir:=.}"/diag.sh init
require_plugin imtcp
require_plugin mmnormalize

lognorm_incdir=$(pkg-config --variable=includedir lognorm 2>/dev/null)
if ! grep -qs 'LN_FFIELD_RAW_JSON' "${lognorm_incdir:-/usr/include}/lognorm-turbo.h"; then
	printf 'SKIP: liblognorm does not expose LN_FFIELD_RAW_JSON, so the turbo\n'
	printf 'SKIP: json-field reparse is compiled out and cannot be exercised.\n'
	skip_test
fi

generate_conf
add_conf '
module(load="../plugins/imtcp/.libs/imtcp")
module(load="../plugins/mmnormalize/.libs/mmnormalize")
input(type="imtcp" port="0"
	listenPortFileName="'$RSYSLOG_DYNNAME'.tcpflood_port" ruleset="norm")

template(name="tree" type="string" string="%$!%\n")

ruleset(name="norm") {
	action(type="mmnormalize" useRawMsg="on" turbo="on"
		rule="rule=:%.:json%")
	action(type="omfile" file="'$RSYSLOG_OUT_LOG'" template="tree")
}
'
startup
tcpflood -m1 -M "\"{\\\"f\\\":1.5,\\\"i\\\":255,\\\"neg\\\":-12,\\\"big\\\":12345678901234,\\\"t\\\":true,\\\"b\\\":false,\\\"s\\\":\\\"255\\\",\\\"o\\\":{\\\"x\\\":7}}\""
shutdown_when_empty
wait_shutdown
export EXPECTED='{ "f": 1.5, "i": 255, "neg": -12, "big": 12345678901234, "t": true, "b": false, "s": "255", "o": { "x": 7 } }'
cmp_exact "$RSYSLOG_OUT_LOG"
exit_test
