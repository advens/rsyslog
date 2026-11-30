.. SPDX-License-Identifier: Apache-2.0

.. _param-mmsigma-mode:
.. _mmsigma.parameter.action.mode:

.. meta::
   :description: match evaluates rules; contribution only merges partials from other peers
   :keywords: rsyslog, mmsigma, mode, contribution, ring

mode
====

.. index::
   single: mmsigma; mode
   single: mode

.. summary-start

``match`` evaluates rules; ``contribution`` only merges partials from other peers.

.. summary-end

This parameter applies to :doc:`../../configuration/modules/mmsigma`.

:Name: mode
:Scope: action
:Type: word
:Default: match
:Required?: no
:Introduced: 8.2612.0

Description
-----------
``match`` evaluates :ref:`param-mmsigma-database` on each message and,
with :ref:`param-mmsigma-corrfile`, runs the correlations.

``contribution`` treats every message as a set of correlation partials
sent by another peer (see :ref:`mmsigma-ring`). The message body must be
the JSON object or array that a matching peer wrote to
``$!sigma_contribution``. :ref:`param-mmsigma-database` is not used,
:ref:`param-mmsigma-corrfile` is required, and
:ref:`param-mmsigma-contribinput-authenticated` must be on.

Any other value selects ``match``.

Action usage
------------
.. _param-mmsigma-action-mode:
.. _mmsigma.parameter.action.mode-usage:

.. code-block:: rsyslog

   action(type="mmsigma" corrfile="/var/lib/sigma/rules.corr.json"
          mode="contribution"
          contribinput.authenticated="on")

See also
--------
See also :doc:`../../configuration/modules/mmsigma`.
