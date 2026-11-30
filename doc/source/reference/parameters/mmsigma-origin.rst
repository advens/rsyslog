.. SPDX-License-Identifier: Apache-2.0

.. _param-mmsigma-origin:
.. _mmsigma.parameter.action.origin:

.. meta::
   :description: Name written into each partial this peer sends
   :keywords: rsyslog, mmsigma, ring, origin, contribution

origin
======

.. index::
   single: mmsigma; origin
   single: origin

.. summary-start

Name written into each partial this peer sends.

.. summary-end

This parameter applies to :doc:`../../configuration/modules/mmsigma`.

:Name: origin
:Scope: action
:Type: string
:Default: none
:Required?: no
:Introduced: 8.2612.0

Description
-----------
The name is carried in every partial written to
``$!sigma_contribution``, so the owner's logs can tell where a partial
came from.

Action usage
------------
.. _param-mmsigma-action-origin:
.. _mmsigma.parameter.action.origin-usage:

.. code-block:: rsyslog

   action(type="mmsigma" database="/var/lib/sigma/rules.sigmac"
          corrfile="/var/lib/sigma/rules.corr.json"
          peercount="4"
          peerindex="2"
          origin="collector-2")

See also
--------
See also :doc:`../../configuration/modules/mmsigma`.
