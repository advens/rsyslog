.. SPDX-License-Identifier: Apache-2.0

.. _param-mmsigma-prevalence_db:
.. _mmsigma.parameter.action.prevalence_db:

.. meta::
   :description: Prevalence table (libenrich .prev) that rules can query for rarity
   :keywords: rsyslog, mmsigma, prevalence, rarity, libenrich

prevalence_db
=============

.. index::
   single: mmsigma; prevalence_db
   single: prevalence_db

.. summary-start

Prevalence table (libenrich ``.prev``) that rules can query for rarity.

.. summary-end

This parameter applies to :doc:`../../configuration/modules/mmsigma`.

:Name: prevalence_db
:Scope: action
:Type: string
:Default: none
:Required?: no
:Introduced: 8.2612.0

Description
-----------
When set, a rule can test ``<field>_prevalence`` (how many times the
value of ``<field>`` was seen), ``<field>_prevalence_edges`` (on how many
collectors) and ``<field>_prevalence_sources`` (from how many sources).
mmsigma looks the values up in the table itself, so these fields do not
depend on the order of actions.

A table that is not warmed up yet answers nothing, so a rare-value rule
does not fire on every value after a restart.

The table is written by another process. mmsigma reloads it on HUP and
when its inode, size or modification time changes. A table that fails
to load keeps the one in use; a table that is missing leaves the
fields unresolved until it appears.

Action usage
------------
.. _param-mmsigma-action-prevalence_db:
.. _mmsigma.parameter.action.prevalence_db-usage:

.. code-block:: rsyslog

   action(type="mmsigma" database="/var/lib/sigma/rules.sigmac"
          prevalence_db="/var/db/enrich/prevalence.prev")

See also
--------
See also :doc:`../../configuration/modules/mmsigma`.
