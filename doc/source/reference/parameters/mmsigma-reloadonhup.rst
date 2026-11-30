.. SPDX-License-Identifier: Apache-2.0

.. _param-mmsigma-reloadonhup:
.. _mmsigma.parameter.action.reloadonhup:

.. meta::
   :description: Reload the rule set, correlation file and prevalence table on HUP
   :keywords: rsyslog, mmsigma, reload, hup, signal

reloadonhup
===========

.. index::
   single: mmsigma; reloadonhup
   single: reloadonhup

.. summary-start

Reload the rule set, correlation file and prevalence table on HUP.

.. summary-end

This parameter applies to :doc:`../../configuration/modules/mmsigma`.

:Name: reloadonhup
:Scope: action
:Type: binary
:Default: on
:Required?: no
:Introduced: 8.2612.0

Description
-----------
When enabled, a HUP reloads :ref:`param-mmsigma-database`,
:ref:`param-mmsigma-corrfile` and :ref:`param-mmsigma-prevalence_db`.
A file that fails to load keeps the version in use.

The files are also checked for changes every 100 messages, whatever
this setting is.

Action usage
------------
.. _param-mmsigma-action-reloadonhup:
.. _mmsigma.parameter.action.reloadonhup-usage:

.. code-block:: rsyslog

   action(type="mmsigma" database="/var/lib/sigma/rules.sigmac"
          reloadonhup="off")

See also
--------
See also :doc:`../../configuration/modules/mmsigma`.
