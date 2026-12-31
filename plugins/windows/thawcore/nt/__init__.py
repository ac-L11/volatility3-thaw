# Copyright 2026 ac&L11. Licensed under the Volatility Software License 1.0,
# available at https://www.volatilityfoundation.org/license/vsl-v1.0
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.

"""The system calls, one file per kind.

Every file but ``base`` and ``request`` has the same three things, which :mod:`..kernel` puts together:
``HANDLERS`` (who answers a call), ``NARROW`` (its 32-bit arguments) and ``alternatives``
(the other plausible answers).
"""
