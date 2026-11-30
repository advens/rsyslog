.. SPDX-License-Identifier: Apache-2.0

.. _param-mmsigma-timestampfield:
.. _mmsigma.parameter.action.timestampfield:

.. meta::
   :description: Parsed field that holds the event time for correlation
   :keywords: rsyslog, mmsigma, correlation, timestamp, field

timestampfield
==============

.. index::
   single: mmsigma; timestampfield
   single: timestampfield

.. summary-start

Parsed field that holds the event time for correlation.

.. summary-end

This parameter applies to :doc:`../../configuration/modules/mmsigma`.

:Name: timestampfield
:Scope: action
:Type: string
:Default: @timestamp
:Required?: no
:Introduced: 8.2612.0

Description
-----------
Used when :ref:`param-mmsigma-uselogtimestamp` is on. The value may be
a number of seconds since the epoch (fractions allowed), an ISO 8601 or
RFC 5424 time, or an RFC 3164 time (the year is inferred).

Action usage
------------
.. _param-mmsigma-action-timestampfield:
.. _mmsigma.parameter.action.timestampfield-usage:

.. code-block:: rsyslog

   action(type="mmsigma" database="/var/lib/sigma/rules.sigmac"
          corrfile="/var/lib/sigma/rules.corr.json"
          timestampfield="event.created")

See also
--------
See also :doc:`../../configuration/modules/mmsigma`.
