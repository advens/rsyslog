.. SPDX-License-Identifier: Apache-2.0

.. _param-mmsigma-peercount:
.. _mmsigma.parameter.action.peercount:

.. meta::
   :description: Number of collectors in the correlation ring; 1 keeps correlation local
   :keywords: rsyslog, mmsigma, ring, peer, distributed correlation

peercount
=========

.. index::
   single: mmsigma; peercount
   single: peercount

.. summary-start

Number of collectors in the correlation ring; 1 keeps correlation local.

.. summary-end

This parameter applies to :doc:`../../configuration/modules/mmsigma`.

:Name: peercount
:Scope: action
:Type: integer
:Default: 1
:Required?: no
:Introduced: 8.2612.0

Description
-----------
With more than one peer, each correlation group has one owner in the
ring, chosen from the correlation and its group values. A peer applies
the events of the groups it owns and writes a partial for every other
group to ``$!sigma_contribution``, for the configuration to forward.

A value below 1 is replaced by 1.

See :ref:`mmsigma-ring`.

Action usage
------------
.. _param-mmsigma-action-peercount:
.. _mmsigma.parameter.action.peercount-usage:

.. code-block:: rsyslog

   action(type="mmsigma" database="/var/lib/sigma/rules.sigmac"
          corrfile="/var/lib/sigma/rules.corr.json"
          peercount="4"
          peerindex="2")

See also
--------
See also :doc:`../../configuration/modules/mmsigma`.
