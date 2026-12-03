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

The file is reloaded on HUP and when its inode or modification time
changes. A file that fails to load keeps the correlations in use. A
correlation whose window, base rules, condition, group-by fields and
value field are unchanged keeps its open groups across the reload, so
a window that spans a rule deploy still fires, and a group that already
fired does not fire again. Changing only its threshold, title or level
keeps the groups too. Base rules are compared by their names in
``base_rule_names``, so a deploy that adds or removes other rules, and
renumbers them, does not reset the correlation. Any other change starts
that correlation from empty.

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
