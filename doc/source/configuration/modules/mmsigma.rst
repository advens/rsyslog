.. SPDX-License-Identifier: Apache-2.0

.. _mmsigma:

.. meta::
   :description: Match compiled Sigma rules and Sigma correlations against parsed log messages in rsyslog.
   :keywords: rsyslog, mmsigma, sigma, detection, correlation, libsigma

*******************************************
mmsigma: Sigma Rule and Correlation Module
*******************************************

====================  ==================================================
**Module Name:**      **mmsigma**
**Author:**           Jeremie Jourdin <jeremie.jourdin@advens.fr>
**Available since:**  8.2612.0
====================  ==================================================

.. summary-start

Evaluates compiled Sigma rules and Sigma correlations against the parsed
fields of each message and writes the rules that fired into the message.

.. summary-end

Purpose
=======

mmsigma runs `Sigma <https://sigmahq.io>`_ detection rules inside rsyslog.
The rules are compiled ahead of time by pySigma-backend-libsigma into a
``.sigmac`` artifact, and correlation rules into ``rules.corr.json``.
mmsigma loads both with libsigma and evaluates every message against
them, so detection needs no separate service.

Rules match on field names such as ``source.ip`` or ``process.command_line``.
mmsigma reads them from the parse result of :doc:`mmnormalize` with
``turbo="on"``, or from the ``$!`` tree for a field the configuration
set after the parse. Without the turbo parse result every field is read
from ``$!``: matching is the same, only slower, and the
``turbo.missing`` counter rises.

mmsigma is a message modification module: call it as an action after
the parse. It does not drop or route messages; the configuration
decides what to do with a message that carries a result.

Main Features
=============

- Sigma selection rules, compiled once, evaluated per message.
- Sigma correlations (``event_count``, ``value_count``, ``temporal``,
  ``temporal_ordered``, ``value_sum``, ``value_avg``, ``value_percentile``,
  ``value_median``, ``beaconing``) on the event time, with bounded memory.
- Correlation across several collectors: each group has one owner, and
  the other collectors send it their partials.
- Rarity fields from a libenrich prevalence table.
- Rule set, correlations and prevalence table reload on HUP or when the
  file changes, without dropping messages.
- Optional Ed25519 signatures on the rule set and the correlations.

Requirements
============

- libsigma 4.4.0 or later.
- libenrich, for :ref:`param-mmsigma-prevalence_db`.
- rsyslog built with ``--enable-openssl``, for
  :ref:`param-mmsigma-verifykey`.
- liblognorm with turbo support is recommended (see :doc:`mmnormalize`).

Build rsyslog with ``--enable-mmsigma``.

Configuration Parameters
========================

.. note::

   Parameter names are case-insensitive; camelCase is recommended for
   readability.

Action Parameters
-----------------

.. list-table::
   :widths: 30 70
   :header-rows: 1

   * - Parameter
     - Summary
   * - :ref:`param-mmsigma-database`
     - .. include:: ../../reference/parameters/mmsigma-database.rst
        :start-after: .. summary-start
        :end-before: .. summary-end
   * - :ref:`param-mmsigma-target`
     - .. include:: ../../reference/parameters/mmsigma-target.rst
        :start-after: .. summary-start
        :end-before: .. summary-end
   * - :ref:`param-mmsigma-reloadonhup`
     - .. include:: ../../reference/parameters/mmsigma-reloadonhup.rst
        :start-after: .. summary-start
        :end-before: .. summary-end
   * - :ref:`param-mmsigma-verifykey`
     - .. include:: ../../reference/parameters/mmsigma-verifykey.rst
        :start-after: .. summary-start
        :end-before: .. summary-end
   * - :ref:`param-mmsigma-prevalence_db`
     - .. include:: ../../reference/parameters/mmsigma-prevalence_db.rst
        :start-after: .. summary-start
        :end-before: .. summary-end
   * - :ref:`param-mmsigma-corrfile`
     - .. include:: ../../reference/parameters/mmsigma-corrfile.rst
        :start-after: .. summary-start
        :end-before: .. summary-end
   * - :ref:`param-mmsigma-corrmaxgroups`
     - .. include:: ../../reference/parameters/mmsigma-corrmaxgroups.rst
        :start-after: .. summary-start
        :end-before: .. summary-end
   * - :ref:`param-mmsigma-corrmaxdistinct`
     - .. include:: ../../reference/parameters/mmsigma-corrmaxdistinct.rst
        :start-after: .. summary-start
        :end-before: .. summary-end
   * - :ref:`param-mmsigma-corrmaxeventspergroup`
     - .. include:: ../../reference/parameters/mmsigma-corrmaxeventspergroup.rst
        :start-after: .. summary-start
        :end-before: .. summary-end
   * - :ref:`param-mmsigma-uselogtimestamp`
     - .. include:: ../../reference/parameters/mmsigma-uselogtimestamp.rst
        :start-after: .. summary-start
        :end-before: .. summary-end
   * - :ref:`param-mmsigma-timestampfield`
     - .. include:: ../../reference/parameters/mmsigma-timestampfield.rst
        :start-after: .. summary-start
        :end-before: .. summary-end
   * - :ref:`param-mmsigma-corrmaxahead`
     - .. include:: ../../reference/parameters/mmsigma-corrmaxahead.rst
        :start-after: .. summary-start
        :end-before: .. summary-end
   * - :ref:`param-mmsigma-corrmaxbehind`
     - .. include:: ../../reference/parameters/mmsigma-corrmaxbehind.rst
        :start-after: .. summary-start
        :end-before: .. summary-end
   * - :ref:`param-mmsigma-corrmaxbytes`
     - .. include:: ../../reference/parameters/mmsigma-corrmaxbytes.rst
        :start-after: .. summary-start
        :end-before: .. summary-end
   * - :ref:`param-mmsigma-mode`
     - .. include:: ../../reference/parameters/mmsigma-mode.rst
        :start-after: .. summary-start
        :end-before: .. summary-end
   * - :ref:`param-mmsigma-peercount`
     - .. include:: ../../reference/parameters/mmsigma-peercount.rst
        :start-after: .. summary-start
        :end-before: .. summary-end
   * - :ref:`param-mmsigma-peerindex`
     - .. include:: ../../reference/parameters/mmsigma-peerindex.rst
        :start-after: .. summary-start
        :end-before: .. summary-end
   * - :ref:`param-mmsigma-origin`
     - .. include:: ../../reference/parameters/mmsigma-origin.rst
        :start-after: .. summary-start
        :end-before: .. summary-end
   * - :ref:`param-mmsigma-contribinput`
     - .. include:: ../../reference/parameters/mmsigma-contribinput.rst
        :start-after: .. summary-start
        :end-before: .. summary-end
   * - :ref:`param-mmsigma-contribinput-authenticated`
     - .. include:: ../../reference/parameters/mmsigma-contribinput-authenticated.rst
        :start-after: .. summary-start
        :end-before: .. summary-end

.. toctree::
   :hidden:

   ../../reference/parameters/mmsigma-database
   ../../reference/parameters/mmsigma-target
   ../../reference/parameters/mmsigma-reloadonhup
   ../../reference/parameters/mmsigma-verifykey
   ../../reference/parameters/mmsigma-prevalence_db
   ../../reference/parameters/mmsigma-corrfile
   ../../reference/parameters/mmsigma-corrmaxgroups
   ../../reference/parameters/mmsigma-corrmaxdistinct
   ../../reference/parameters/mmsigma-corrmaxeventspergroup
   ../../reference/parameters/mmsigma-uselogtimestamp
   ../../reference/parameters/mmsigma-timestampfield
   ../../reference/parameters/mmsigma-corrmaxahead
   ../../reference/parameters/mmsigma-corrmaxbehind
   ../../reference/parameters/mmsigma-corrmaxbytes
   ../../reference/parameters/mmsigma-mode
   ../../reference/parameters/mmsigma-peercount
   ../../reference/parameters/mmsigma-peerindex
   ../../reference/parameters/mmsigma-origin
   ../../reference/parameters/mmsigma-contribinput
   ../../reference/parameters/mmsigma-contribinput-authenticated

.. _mmsigma-output:

Output
======

When at least one rule fires, mmsigma writes an object to
:ref:`param-mmsigma-target` (``$!sigma`` by default):

.. code-block:: json

   {
     "matched": true,
     "count": 2,
     "rules": [
       {"id": 1042, "verdict": "alert", "severity": 3, "score": 0.7,
        "mitre": "T1059.001"},
       {"id": 2210, "verdict": "escalate", "severity": 4, "score": 0.9}
     ]
   }

``count`` is the number of rules that fired. ``rules`` lists at most 64
of them; the rest are counted in ``hits.truncated``, and correlation
still receives every rule that fired. ``verdict`` is ``alert``,
``escalate`` or ``benign``. ``score`` is the score the rule was compiled
with, and ``mitre`` its first MITRE ATT&CK technique, present only when
the rule has one. mmsigma does not combine the rules into one verdict:
that is left to the stage that reads the result.

When a correlation fires, mmsigma writes ``$!sigma_correlation``:

.. code-block:: json

   {
     "matched": true,
     "count": 1,
     "correlations": [
       {"rule_id": "c1d4...", "title": "Many failed logons",
        "type": "event_count", "level": "high",
        "fidelity_tier": "strong", "fidelity_weight": 0.6,
        "remote": false,
        "group_by": ["source.ip"], "group": {"source.ip": "192.0.2.7"},
        "observed": 25, "threshold": 20,
        "base_rule_ids": ["0b2c..."]}
     ]
   }

``technique`` and ``value_field`` are added when the correlation has
them. ``remote`` is true when the group's state includes partials from
another collector.

.. _mmsigma-signing:

Signed artifacts
================

mmsigma runs whatever rule set it loads, so a writable rule file is a
way to change detection. With :ref:`param-mmsigma-verifykey`, mmsigma
loads the rule set and the correlations only when they carry an Ed25519
signature from a known key. Signing happens where the rules are
compiled; the collectors only hold public keys.

Create a signing key once, and keep the private key off the collectors:

.. code-block:: shell

   openssl genpkey -algorithm ed25519 -out sigma-sign.key
   openssl pkey -in sigma-sign.key -pubout -out sigma-sign.pub

Sign each artifact after it is compiled (OpenSSL 3.0 or later):

.. code-block:: shell

   openssl pkeyutl -sign -rawin -inkey sigma-sign.key \
       -in rules.sigmac -out rules.sigmac.sig
   openssl pkeyutl -sign -rawin -inkey sigma-sign.key \
       -in rules.corr.json -out rules.corr.json.sig

Deploy ``sigma-sign.pub`` to the collectors and the ``.sig`` files next
to the artifacts. To rotate, add the new public key to the file, sign
with the new key, then remove the old key.

.. _mmsigma-ring:

Correlation across collectors
=============================

When the events of one correlation group reach several collectors, each
collector sees only part of them. With :ref:`param-mmsigma-peercount`
greater than 1, the collectors form a ring. Every group has one owner,
chosen from the correlation and its group values, so every collector
agrees on it without talking to the others. A group-by field that the
correlation keys without regard to case (``group_by_fold``) is lowercased
before the owner is chosen, and the partial carries the lowercased value,
so ``JDOE`` and ``jdoe`` reach the same owner.

On each collector, mmsigma applies the events of the groups this
collector owns. For a group owned by another collector it writes a
partial to ``$!sigma_contribution``, a JSON array. The configuration
forwards that array to the owner, where an input receives it and
mmsigma merges it, either in the same action
(:ref:`param-mmsigma-contribinput`) or in a separate action with
``mode="contribution"``. The owner drops a partial for a group it does
not own.

A partial is merged as it is, so the receiving input must accept only
the other ring members: mutual TLS with ``StreamDriver.AuthMode="x509/name"``
and the peers listed in ``PermittedPeer``. mmsigma refuses to start a receiving
action until :ref:`param-mmsigma-contribinput-authenticated` states that
this is done.

All collectors of a ring must load the same correlation file and use
the same :ref:`param-mmsigma-peercount`.

Statistic Counters
==================

mmsigma registers one ``mmsigma`` object in :doc:`impstats`. Counters
for correlation state carry their total across reloads.

.. list-table::
   :widths: 35 65
   :header-rows: 1

   * - Counter
     - Meaning
   * - ``events``
     - Messages evaluated, including partials.
   * - ``matched.events``
     - Messages on which at least one rule fired.
   * - ``turbo.missing``
     - Messages evaluated from the ``$!`` tree because the turbo parse
       result was gone (for example after a disk queue).
   * - ``regex.skipped``
     - Regular expressions in the current rule set that failed to
       compile. Those rules never match.
   * - ``artifact.rejected``
     - Loads of the rule set or the correlations refused because the
       signature is missing or does not verify
       (:ref:`param-mmsigma-verifykey`).
   * - ``hits.truncated``
     - Rules that fired but were left out of ``rules`` (more than 64 on
       one message).
   * - ``corr.timestamp.fallback``
     - Events with no usable event time, placed at the receive time.
   * - ``corr.timestamp.syslog``
     - Events placed at the syslog header time, no time field found.
   * - ``corr.timestamp.ahead``, ``corr.timestamp.behind``
     - Event or partial times clamped by
       :ref:`param-mmsigma-corrmaxahead` or
       :ref:`param-mmsigma-corrmaxbehind`.
   * - ``corr.value.overflow``
     - Correlation field values too large for the per message buffer,
       treated as absent.
   * - ``corr.contrib.emit``, ``corr.contrib.emit.failed``
     - Partials written for other collectors, and partials that could
       not be encoded.
   * - ``corr.contrib.ingest``, ``corr.contrib.drop``
     - Partials merged, and partials refused (invalid, or for a group
       this collector does not own).
   * - ``corr.groups.evicted``
     - Groups evicted by :ref:`param-mmsigma-corrmaxgroups`.
   * - ``corr.distinct.evicted``
     - Values evicted by :ref:`param-mmsigma-corrmaxdistinct`.
   * - ``corr.events.overwritten``
     - Events overwritten by :ref:`param-mmsigma-corrmaxeventspergroup`.
   * - ``corr.memory.bytes``
     - Bytes of correlation group state now, a level rather than a
       total.
   * - ``corr.memory.evicted``
     - Groups evicted to stay under :ref:`param-mmsigma-corrmaxbytes`.
   * - ``corr.hotkey.fallback``
     - Overwrites on a group that filled in less than half its window.
   * - ``corr.fires.suppressed``, ``corr.fires.truncated``
     - Fires held back because the group already fired in its window,
       and fires beyond the per message limit.
   * - ``corr.watermark.late``
     - ``temporal_ordered`` events older than the accepted lateness.
   * - ``corr.event.skipped_missing_field``
     - Events skipped because a ``group-by`` field was missing.
   * - ``corr.values.nonnumeric``
     - Values ignored by a numeric correlation because they were not
       numbers.
   * - ``corr.group.evidence_dropped``, ``corr.seen.truncated``, ``corr.hits.truncated``
     - Evidence the engine could not keep for a group.
   * - ``corr.oom.dropped``
     - Events dropped by the engine on a failed allocation.
   * - ``corr.condition.over_arity``
     - Correlations rejected because their condition names more than 64
       rules.
   * - ``corr.rules.rejected``, ``corr.groupby.truncated``,
       ``corr.baserules.truncated``, ``corr.rids.dropped``
     - Correlations the loader rejected or shortened.

Examples
========

Detection on one collector
--------------------------

.. code-block:: rsyslog

   module(load="mmnormalize")
   module(load="mmsigma")

   action(type="mmnormalize" rulebase="/etc/rsyslog.d/ecs.rb" turbo="on")
   action(type="mmsigma"
          database="/var/lib/sigma/rules.sigmac"
          corrfile="/var/lib/sigma/rules.corr.json"
          verifykey="/etc/rsyslog.d/sigma-sign.pub")

   if exists($!sigma) or exists($!sigma_correlation) then {
       action(type="omfile" file="/var/log/detections.json"
              template="RSYSLOG_DebugFormat")
   }

Correlation on a ring of three collectors
-----------------------------------------

This is the configuration of collector 1. The other two use
``peerindex="0"`` and ``peerindex="2"``. Partials travel on port 6514
with mutual TLS; only the three collectors' certificates are accepted.

.. code-block:: rsyslog

   module(load="mmnormalize")
   module(load="mmsigma")

   global(DefaultNetstreamDriver="ossl"
          DefaultNetstreamDriverCAFile="/etc/rsyslog.d/tls/ca.pem"
          DefaultNetstreamDriverCertFile="/etc/rsyslog.d/tls/collector-1.pem"
          DefaultNetstreamDriverKeyFile="/etc/rsyslog.d/tls/collector-1.key")

   module(load="imtcp" StreamDriver.Name="ossl" StreamDriver.Mode="1"
          StreamDriver.AuthMode="x509/name"
          PermittedPeer=["collector-0.example.net",
                         "collector-1.example.net",
                         "collector-2.example.net"])
   input(type="imtcp" port="6514" name="sigma_ring" ruleset="detect")

   template(name="sigma_partials" type="string"
            string="%$!sigma_contribution%\n")

   ruleset(name="detect") {
       if $inputname != "sigma_ring" then {
           action(type="mmnormalize" rulebase="/etc/rsyslog.d/ecs.rb" turbo="on")
       }
       action(type="mmsigma"
              database="/var/lib/sigma/rules.sigmac"
              corrfile="/var/lib/sigma/rules.corr.json"
              peercount="3" peerindex="1" origin="collector-1"
              contribinput="sigma_ring"
              contribinput.authenticated="on")
       if exists($!sigma_contribution) then {
           # One forward per other collector. Each owner drops the
           # partials for groups it does not own (corr.contrib.drop).
           action(type="omfwd" target="collector-0.example.net" port="6514"
                  protocol="tcp" template="sigma_partials"
                  StreamDriver="ossl" StreamDriverMode="1"
                  StreamDriverAuthMode="x509/name"
                  StreamDriverPermittedPeers="collector-0.example.net")
           action(type="omfwd" target="collector-2.example.net" port="6514"
                  protocol="tcp" template="sigma_partials"
                  StreamDriver="ossl" StreamDriverMode="1"
                  StreamDriverAuthMode="x509/name"
                  StreamDriverPermittedPeers="collector-2.example.net")
       }
   }

mmsigma tells partials from log messages by the input name, so a log
line that contains partial JSON is still evaluated as a log line.

Notes
=====

- A reload of :ref:`param-mmsigma-corrfile` keeps the open groups of
  every correlation whose definition did not change. A restart of
  rsyslog starts every correlation window from empty.
- Without :ref:`param-mmsigma-verifykey`, mmsigma does not check where
  a ``.sigmac`` or ``rules.corr.json`` file comes from. Keep them
  writable only by the account that deploys them either way.

See also
========

- :doc:`mmnormalize`
- :doc:`impstats`
- `pySigma-backend-libsigma <https://github.com/advens/pySigma-backend-libsigma>`_
- `libsigma <https://github.com/advens/libsigma>`_
