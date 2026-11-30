.. SPDX-License-Identifier: Apache-2.0

.. _param-mmsigma-contribinput:
.. _mmsigma.parameter.action.contribinput:

.. meta::
   :description: Name of the input whose messages are partials for this action
   :keywords: rsyslog, mmsigma, ring, contribution, input

contribinput
============

.. index::
   single: mmsigma; contribinput
   single: contribinput

.. summary-start

Name of the input whose messages are partials for this action.

.. summary-end

This parameter applies to :doc:`../../configuration/modules/mmsigma`.

:Name: contribinput
:Scope: action
:Type: string
:Default: none
:Required?: no
:Introduced: 8.2612.0

Description
-----------
A message received by the input with this ``name`` is merged into the
correlation state as a set of partials, next to the local events. Every
other message is evaluated as a log message. The decision comes from
the input that received the message, never from its content.

Requires :ref:`param-mmsigma-corrfile` and
:ref:`param-mmsigma-contribinput-authenticated`.

Action usage
------------
.. _param-mmsigma-action-contribinput:
.. _mmsigma.parameter.action.contribinput-usage:

.. code-block:: rsyslog

   action(type="mmsigma" database="/var/lib/sigma/rules.sigmac"
          corrfile="/var/lib/sigma/rules.corr.json"
          contribinput="sigma_ring"
          contribinput.authenticated="on")

See also
--------
See also :doc:`../../configuration/modules/mmsigma`.
