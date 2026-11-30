.. SPDX-License-Identifier: Apache-2.0

.. _param-mmsigma-database:
.. _mmsigma.parameter.action.database:

.. meta::
   :description: Path to the compiled Sigma rule set (.sigmac) that mmsigma evaluates
   :keywords: rsyslog, mmsigma, sigma, rules, sigmac, artifact

database
========

.. index::
   single: mmsigma; database
   single: database

.. summary-start

Path to the compiled Sigma rule set (``.sigmac``) that mmsigma evaluates.

.. summary-end

This parameter applies to :doc:`../../configuration/modules/mmsigma`.

:Name: database
:Scope: action
:Type: string
:Default: none
:Required?: yes, unless mode="contribution"
:Introduced: 8.2612.0

Description
-----------
The file is written by the Sigma compiler (pySigma-backend-libsigma). It
holds the selection rules mmsigma matches against each message.

The file may be missing when rsyslog starts: mmsigma logs a warning,
passes messages through unchanged, and loads the file once it appears.

mmsigma reloads the file on HUP (see :ref:`param-mmsigma-reloadonhup`)
and when its inode or modification time changes. A worker checks the
file every 100 messages. A file that fails to load is logged and the
current rule set stays in use, so write a new artifact to a temporary
name and rename it into place.

Action usage
------------
.. _param-mmsigma-action-database:
.. _mmsigma.parameter.action.database-usage:

.. code-block:: rsyslog

   action(type="mmsigma" database="/var/lib/sigma/rules.sigmac")

See also
--------
See also :doc:`../../configuration/modules/mmsigma`.
