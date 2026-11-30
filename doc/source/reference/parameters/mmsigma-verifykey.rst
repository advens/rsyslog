.. SPDX-License-Identifier: Apache-2.0

.. _param-mmsigma-verifykey:
.. _mmsigma.parameter.action.verifykey:

.. meta::
   :description: Ed25519 public keys (PEM) that must sign the rule set and the correlations; unset loads them unsigned
   :keywords: rsyslog, mmsigma, signature, ed25519, integrity, artifact

verifykey
=========

.. index::
   single: mmsigma; verifykey
   single: verifykey

.. summary-start

Ed25519 public keys (PEM) that must sign the rule set and the correlations; unset loads them unsigned.

.. summary-end

This parameter applies to :doc:`../../configuration/modules/mmsigma`.

:Name: verifykey
:Scope: action
:Type: string
:Default: none
:Required?: no
:Introduced: 8.2612.0

Description
-----------
When set, mmsigma loads :ref:`param-mmsigma-database` and
:ref:`param-mmsigma-corrfile` only when a detached Ed25519 signature
next to the file, ``<file>.sig`` (64 bytes), verifies with one of the
keys. The bytes that verified are the bytes loaded.

A file whose signature is missing or does not verify is not loaded:
at startup that part stays disabled, on a reload the version in use is
kept. The refusal is logged and counted in ``artifact.rejected``, and
the file is checked again until a valid pair is in place, so the file
and its signature can be deployed in either order.

The key file may hold several public keys, to rotate the signing key
without a gap. Every PEM block in it must be an Ed25519 public key, or
the action does not start. The prevalence table is not covered.

Requires rsyslog built with ``--enable-openssl``; otherwise the action
does not start when this parameter is set.

A signature covers the content, not its age: an older artifact signed
with a key still listed still verifies. Remove a retired key from the
file to stop its artifacts from loading.

See :ref:`mmsigma-signing`.

Action usage
------------
.. _param-mmsigma-action-verifykey:
.. _mmsigma.parameter.action.verifykey-usage:

.. code-block:: rsyslog

   action(type="mmsigma" database="/var/lib/sigma/rules.sigmac"
          verifykey="/etc/rsyslog.d/sigma-sign.pub")

See also
--------
See also :doc:`../../configuration/modules/mmsigma`.
