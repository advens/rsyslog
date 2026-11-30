.. SPDX-License-Identifier: Apache-2.0

.. _param-mmsigma-corrmaxbytes:
.. _mmsigma.parameter.action.corrmaxbytes:

.. meta::
   :description: Memory the correlation engine may keep for group state, across all correlations; 0 for no bound
   :keywords: rsyslog, mmsigma, correlation, memory, budget, eviction

corrmaxbytes
============

.. index::
   single: mmsigma; corrmaxbytes
   single: corrmaxbytes

.. summary-start

Memory the correlation engine may keep for group state, across all correlations; 0 for no bound.

.. summary-end

This parameter applies to :doc:`../../configuration/modules/mmsigma`.

:Name: corrmaxbytes
:Scope: action
:Type: size
:Default: 256m
:Required?: no
:Introduced: 8.2612.0

Description
-----------
The per correlation limits (:ref:`param-mmsigma-corrmaxgroups` and the
others) bound each correlation, so without this limit the total grows
with the number of correlations. Over this budget, the correlation that
received the event evicts its own least advanced groups. A correlation
that uses less than its share of half the budget is never trimmed, so a
flood of new keys on one correlation cannot evict the groups of
another.

``k``, ``m`` and ``g`` multiply by powers of 1024, ``K``, ``M`` and
``G`` by powers of 1000. ``0`` removes the bound.

The current level is ``corr.memory.bytes``; evictions are counted in
``corr.memory.evicted``.

Action usage
------------
.. _param-mmsigma-action-corrmaxbytes:
.. _mmsigma.parameter.action.corrmaxbytes-usage:

.. code-block:: rsyslog

   action(type="mmsigma" database="/var/lib/sigma/rules.sigmac"
          corrfile="/var/lib/sigma/rules.corr.json"
          corrmaxbytes="1g")

See also
--------
See also :doc:`../../configuration/modules/mmsigma`.
