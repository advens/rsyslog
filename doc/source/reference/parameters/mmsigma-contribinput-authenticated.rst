.. SPDX-License-Identifier: Apache-2.0

.. _param-mmsigma-contribinput-authenticated:
.. _mmsigma.parameter.action.contribinput-authenticated:

.. meta::
   :description: States that partials arrive over mutual TLS; mmsigma refuses to merge them without it
   :keywords: rsyslog, mmsigma, ring, tls, authentication, contribution

contribinput.authenticated
==========================

.. index::
   single: mmsigma; contribinput.authenticated
   single: contribinput.authenticated

.. summary-start

States that partials arrive over mutual TLS; mmsigma refuses to merge them without it.

.. summary-end

This parameter applies to :doc:`../../configuration/modules/mmsigma`.

:Name: contribinput.authenticated
:Scope: action
:Type: binary
:Default: off
:Required?: yes, with contribinput or mode="contribution"
:Introduced: 8.2612.0

Description
-----------
mmsigma merges a partial into the correlation state as it is. The input
that receives partials is the only check on who sent them, and mmsigma
cannot see how that input is configured. Set this parameter to ``on``
once the input requires a client certificate from a ring member:
``StreamDriver.Mode="1"``, ``StreamDriver.AuthMode="x509/name"`` and
``StreamDriver.PermittedPeers`` listing the peers.

With :ref:`param-mmsigma-contribinput` or ``mode="contribution"``, the
action does not start unless this parameter is on. Every peer that the
input accepts can add to the correlation state.

Action usage
------------
.. _param-mmsigma-action-contribinput-authenticated:
.. _mmsigma.parameter.action.contribinput-authenticated-usage:

.. code-block:: rsyslog

   action(type="mmsigma" database="/var/lib/sigma/rules.sigmac"
          corrfile="/var/lib/sigma/rules.corr.json"
          contribinput="sigma_ring"
          contribinput.authenticated="on")

See also
--------
See also :doc:`../../configuration/modules/mmsigma`.
