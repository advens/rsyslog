.. SPDX-License-Identifier: Apache-2.0

.. _param-mmsigma-target:
.. _mmsigma.parameter.action.target:

.. meta::
   :description: Message variable that receives the match result
   :keywords: rsyslog, mmsigma, target, output, json

target
======

.. index::
   single: mmsigma; target
   single: target

.. summary-start

Message variable that receives the match result.

.. summary-end

This parameter applies to :doc:`../../configuration/modules/mmsigma`.

:Name: target
:Scope: action
:Type: string
:Default: !sigma
:Required?: no
:Introduced: 8.2612.0

Description
-----------
mmsigma writes the result object under this path when at least one rule
fires. A message that matches no rule is left unchanged. A leading
``$`` is accepted and ignored.

See :ref:`mmsigma-output` for the layout of the object.

Action usage
------------
.. _param-mmsigma-action-target:
.. _mmsigma.parameter.action.target-usage:

.. code-block:: rsyslog

   action(type="mmsigma" database="/var/lib/sigma/rules.sigmac"
          target="!detect")

See also
--------
See also :doc:`../../configuration/modules/mmsigma`.
