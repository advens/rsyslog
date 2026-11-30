.. SPDX-License-Identifier: Apache-2.0

.. _param-mmsigma-corrmaxgroups:
.. _mmsigma.parameter.action.corrmaxgroups:

.. meta::
   :description: Groups one correlation keeps; past it the least advanced group is evicted
   :keywords: rsyslog, mmsigma, correlation, groups, eviction, memory

corrmaxgroups
=============

.. index::
   single: mmsigma; corrmaxgroups
   single: corrmaxgroups

.. summary-start

Groups one correlation keeps; past it the least advanced group is evicted.

.. summary-end

This parameter applies to :doc:`../../configuration/modules/mmsigma`.

:Name: corrmaxgroups
:Scope: action
:Type: positive integer
:Default: 50000
:Required?: no
:Introduced: 8.2612.0

Description
-----------
A group is one combination of a correlation's ``group-by`` values. The
limit applies to each correlation on its own. When a new group would
exceed it, the engine evicts a group, preferring the groups closest to
the start of their condition and, among those, the least recently used.

Evictions are counted in ``corr.groups.evicted``.

Action usage
------------
.. _param-mmsigma-action-corrmaxgroups:
.. _mmsigma.parameter.action.corrmaxgroups-usage:

.. code-block:: rsyslog

   action(type="mmsigma" database="/var/lib/sigma/rules.sigmac"
          corrfile="/var/lib/sigma/rules.corr.json"
          corrmaxgroups="100000")

See also
--------
See also :doc:`../../configuration/modules/mmsigma`.
