# Copyright 2026 ac&L11. Licensed under the Volatility Software License 1.0,
# available at https://www.volatilityfoundation.org/license/vsl-v1.0
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.

"""Thaw core: resume code frozen in a memory image and record its system calls.

Nothing in this package imports Volatility, so every part can be unit tested on
its own.  The Volatility plugin only provides a :class:`~.source.Source`.
"""
