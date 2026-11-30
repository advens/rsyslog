.. SPDX-License-Identifier: Apache-2.0

.. _param-mmsigma-corrmaxeventspergroup:
.. _mmsigma.parameter.action.corrmaxeventspergroup:

.. meta::
   :description: Events one group keeps inside its window; past it the oldest is overwritten
   :keywords: rsyslog, mmsigma, correlation, events, window

corrmaxeventspergroup
=====================

.. index::
   single: mmsigma; corrmaxeventspergroup
   single: corrmaxeventspergroup

.. summary-start

Events one group keeps inside its window; past it the oldest is overwritten.

.. summary-end

This parameter applies to :doc:`../../configuration/modules/mmsigma`.

:Name: corrmaxeventspergroup
:Scope: action
:Type: positive integer
:Default: 4096
:Required?: no
:Introduced: 8.2612.0

Description
-----------
Counting and sequence correlations keep the time of each event inside
the window. Past this limit the oldest entry is overwritten.

Overwrites are counted in ``corr.events.overwritten``.

Action usage
------------
.. _param-mmsigma-action-corrmaxeventspergroup:
.. _mmsigma.parameter.action.corrmaxeventspergroup-usage:

.. code-block:: rsyslog

   action(type="mmsigma" database="/var/lib/sigma/rules.sigmac"
          corrfile="/var/lib/sigma/rules.corr.json"
          corrmaxeventspergroup="8192")

See also
--------
See also :doc:`../../configuration/modules/mmsigma`.
