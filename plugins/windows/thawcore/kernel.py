# Copyright 2026 ac&L11. Licensed under the Volatility Software License 1.0,
# available at https://www.volatilityfoundation.org/license/vsl-v1.0
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.

"""Answers to system calls.

The image has no running kernel, so every answer comes with its basis:

* ``image``      follows from the image alone (memory calls, the process list, ...)
* ``assumed``    depends on a world that is not in the image (files, network, ...)
* ``supplied``   data from a server reply that the analyst provided
* ``forced``     an assumed answer that exploration deliberately flipped
* ``unmodelled`` no model for this call; it fails with STATUS_NOT_IMPLEMENTED

The baseline world is empty: files, keys and hosts that the code asks for do not exist,
while anything the code creates itself does.

The calls themselves are in :mod:`.nt`, one file per kind.  This module puts them together.
"""

from typing import Tuple

from .nt import file, gui, memory, process, registry, request, sync, system
from .nt.base import (  # noqa: F401 - the engine and the tests use these names from here
    ASSUMED, FORCED, NOT_IMPLEMENTED, SYNTHETIC_BASE, UNMODELLED, Answer, Call, World, status_name,
)  # fmt: skip
from .nt.gui import KEY_PRESSED, MESSAGES, QUIT  # noqa: F401
from .nt.memory import reserve  # noqa: F401

PARTS = (memory, file, registry, sync, process, system, gui)
HANDLERS = {name: handler for part in PARTS for name, handler in part.HANDLERS.items()}
# Arguments that are only 32 bits wide; the upper half of their register is undefined
NARROW = {name: positions for part in PARTS for name, positions in part.NARROW.items()}


def is_reissued(name: str, world: World) -> bool:
    """Whether a thread that waits here must repeat the call instead of returning from it."""
    return name in sync.DELIVERIES or name == "NtUserGetMessage" or bool(request.ending(world))


def answer(c: Call) -> Answer:
    if c.pending and request.ending(c.world):
        return request.end(c)
    handler = sync.idle if c.pending and c.name in sync.DELIVERIES else HANDLERS.get(c.name)
    if handler is None:
        return Answer(NOT_IMPLEMENTED, UNMODELLED)
    return handler(c)


def alternatives(c: Call) -> Tuple[str, ...]:
    """The other plausible answers to an environment question.

    Called before the baseline answer is given and must not change anything.
    """
    if c.pending and request.ending(c.world):
        return request.alternatives(c)
    for part in PARTS:
        found = part.alternatives(c)
        if found:
            return found
    return ()
