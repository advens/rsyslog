.. SPDX-License-Identifier: Apache-2.0

.. _param-mmsigma-uselogtimestamp:
.. _mmsigma.parameter.action.uselogtimestamp:

.. meta::
   :description: Place events in correlation windows by their own time instead of the receive time
   :keywords: rsyslog, mmsigma, correlation, timestamp, event time

uselogtimestamp
===============

.. index::
   single: mmsigma; uselogtimestamp
   single: uselogtimestamp

.. summary-start

Place events in correlation windows by their own time instead of the receive time.

.. summary-end

This parameter applies to :doc:`../../configuration/modules/mmsigma`.

:Name: uselogtimestamp
:Scope: action
:Type: binary
:Default: on
:Required?: no
:Introduced: 8.2612.0

Description
-----------
When enabled, the correlation engine uses the event time parsed from
the message. mmsigma reads :ref:`param-mmsigma-timestampfield` first,
then ``time``, ``timestamp`` and ``event.created``, then ``event.date``
with ``event.time``, and finally the syslog header timestamp. A message
with no usable time uses the receive time and is counted in
``corr.timestamp.fallback``.

The event time is clamped to the window set by
:ref:`param-mmsigma-corrmaxahead` and :ref:`param-mmsigma-corrmaxbehind`
around the receive time.

When disabled, every event is placed at its receive time.

Action usage
------------
.. _param-mmsigma-action-uselogtimestamp:
.. _mmsigma.parameter.action.uselogtimestamp-usage:

.. code-block:: rsyslog

   action(type="mmsigma" database="/var/lib/sigma/rules.sigmac"
          corrfile="/var/lib/sigma/rules.corr.json"
          uselogtimestamp="off")

See also
--------
See also :doc:`../../configuration/modules/mmsigma`.
