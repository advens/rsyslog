.. SPDX-License-Identifier: Apache-2.0

.. _param-mmsigma-corrmaxdistinct:
.. _mmsigma.parameter.action.corrmaxdistinct:

.. meta::
   :description: Distinct values one group of a value_count correlation keeps
   :keywords: rsyslog, mmsigma, correlation, value_count, distinct

corrmaxdistinct
===============

.. index::
   single: mmsigma; corrmaxdistinct
   single: corrmaxdistinct

.. summary-start

Distinct values one group of a ``value_count`` correlation keeps.

.. summary-end

This parameter applies to :doc:`../../configuration/modules/mmsigma`.

:Name: corrmaxdistinct
:Scope: action
:Type: positive integer
:Default: 10000
:Required?: no
:Introduced: 8.2612.0

Description
-----------
A ``value_count`` correlation counts the distinct values of a field per
group. Past this limit the least recently seen value is dropped, so a
correlation whose threshold is above the limit cannot fire. Keep the
limit above the largest ``value_count`` threshold.

Drops are counted in ``corr.distinct.evicted``.

Action usage
------------
.. _param-mmsigma-action-corrmaxdistinct:
.. _mmsigma.parameter.action.corrmaxdistinct-usage:

.. code-block:: rsyslog

   action(type="mmsigma" database="/var/lib/sigma/rules.sigmac"
          corrfile="/var/lib/sigma/rules.corr.json"
          corrmaxdistinct="50000")

See also
--------
See also :doc:`../../configuration/modules/mmsigma`.
