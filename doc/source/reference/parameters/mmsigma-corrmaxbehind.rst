.. SPDX-License-Identifier: Apache-2.0

.. _param-mmsigma-corrmaxbehind:
.. _mmsigma.parameter.action.corrmaxbehind:

.. meta::
   :description: Seconds an event time may be behind the receive time
   :keywords: rsyslog, mmsigma, correlation, timestamp, late events

corrmaxbehind
=============

.. index::
   single: mmsigma; corrmaxbehind
   single: corrmaxbehind

.. summary-start

Seconds an event time may be behind the receive time.

.. summary-end

This parameter applies to :doc:`../../configuration/modules/mmsigma`.

:Name: corrmaxbehind
:Scope: action
:Type: non-negative integer
:Default: 3600
:Required?: no
:Introduced: 8.2612.0

Description
-----------
An earlier event time is clamped to the receive time minus this value
and counted in ``corr.timestamp.behind``. The same bound applies to the
time a contribution carries.

Raise it when messages arrive late in bulk, for example from a disk
queue that drained after an outage.

Action usage
------------
.. _param-mmsigma-action-corrmaxbehind:
.. _mmsigma.parameter.action.corrmaxbehind-usage:

.. code-block:: rsyslog

   action(type="mmsigma" database="/var/lib/sigma/rules.sigmac"
          corrfile="/var/lib/sigma/rules.corr.json"
          corrmaxbehind="86400")

See also
--------
See also :doc:`../../configuration/modules/mmsigma`.
