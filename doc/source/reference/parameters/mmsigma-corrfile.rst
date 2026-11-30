.. SPDX-License-Identifier: Apache-2.0

.. _param-mmsigma-corrfile:
.. _mmsigma.parameter.action.corrfile:

.. meta::
   :description: Path to the Sigma correlation rules (rules.corr.json); unset disables correlation
   :keywords: rsyslog, mmsigma, correlation, rules, window

corrfile
========

.. index::
   single: mmsigma; corrfile
   single: corrfile

.. summary-start

Path to the Sigma correlation rules (``rules.corr.json``); unset disables correlation.

.. summary-end

This parameter applies to :doc:`../../configuration/modules/mmsigma`.

:Name: corrfile
:Scope: action
:Type: string
:Default: none
:Required?: no
:Introduced: 8.2612.0

Description
-----------
The file is written by the Sigma compiler next to the ``.sigmac``
artifact. When it is set, every rule that fires on a message is fed to
the correlation engine, and a correlation that fires is written to
``$!sigma_correlation`` (see :ref:`mmsigma-output`).

The file is reloaded on HUP and when its modification time changes. A
file that fails to load keeps the correlations in use. A reload starts
every correlation window from empty.

Required when :ref:`param-mmsigma-mode` is ``contribution`` or
:ref:`param-mmsigma-contribinput` is set.

Action usage
------------
.. _param-mmsigma-action-corrfile:
.. _mmsigma.parameter.action.corrfile-usage:

.. code-block:: rsyslog

   action(type="mmsigma" database="/var/lib/sigma/rules.sigmac"
          corrfile="/var/lib/sigma/rules.corr.json")

See also
--------
See also :doc:`../../configuration/modules/mmsigma`.
