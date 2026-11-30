.. SPDX-License-Identifier: Apache-2.0

.. _param-mmsigma-peerindex:
.. _mmsigma.parameter.action.peerindex:

.. meta::
   :description: This collector's position in the correlation ring, from 0 to peercount - 1
   :keywords: rsyslog, mmsigma, ring, peer, distributed correlation

peerindex
=========

.. index::
   single: mmsigma; peerindex
   single: peerindex

.. summary-start

This collector's position in the correlation ring, from 0 to peercount - 1.

.. summary-end

This parameter applies to :doc:`../../configuration/modules/mmsigma`.

:Name: peerindex
:Scope: action
:Type: integer
:Default: 0
:Required?: no
:Introduced: 8.2612.0

Description
-----------
Every peer in a ring must use the same :ref:`param-mmsigma-peercount`
and the same correlation file, and a distinct index. An index out of
range is replaced by 0.

See :ref:`mmsigma-ring`.

Action usage
------------
.. _param-mmsigma-action-peerindex:
.. _mmsigma.parameter.action.peerindex-usage:

.. code-block:: rsyslog

   action(type="mmsigma" database="/var/lib/sigma/rules.sigmac"
          corrfile="/var/lib/sigma/rules.corr.json"
          peercount="4"
          peerindex="2")

See also
--------
See also :doc:`../../configuration/modules/mmsigma`.
