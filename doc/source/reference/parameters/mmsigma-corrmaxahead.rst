.. SPDX-License-Identifier: Apache-2.0

.. _param-mmsigma-corrmaxahead:
.. _mmsigma.parameter.action.corrmaxahead:

.. meta::
   :description: Seconds an event time may be ahead of the receive time
   :keywords: rsyslog, mmsigma, correlation, timestamp, clock skew

corrmaxahead
============

.. index::
   single: mmsigma; corrmaxahead
   single: corrmaxahead

.. summary-start

Seconds an event time may be ahead of the receive time.

.. summary-end

This parameter applies to :doc:`../../configuration/modules/mmsigma`.

:Name: corrmaxahead
:Scope: action
:Type: non-negative integer
:Default: 5
:Required?: no
:Introduced: 8.2612.0

Description
-----------
A later event time is clamped to the receive time plus this value and
counted in ``corr.timestamp.ahead``. The same bound applies to the
time a contribution carries.

Keep it small. A time in the future moves its group forward, and later
events with a normal time would then be treated as late.

Action usage
------------
.. _param-mmsigma-action-corrmaxahead:
.. _mmsigma.parameter.action.corrmaxahead-usage:

.. code-block:: rsyslog

   action(type="mmsigma" database="/var/lib/sigma/rules.sigmac"
          corrfile="/var/lib/sigma/rules.corr.json"
          corrmaxahead="30")

See also
--------
See also :doc:`../../configuration/modules/mmsigma`.
