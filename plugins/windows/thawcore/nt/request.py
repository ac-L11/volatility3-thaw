# Copyright 2026 ac&L11. Licensed under the Volatility Software License 1.0,
# available at https://www.volatilityfoundation.org/license/vsl-v1.0
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.

"""Requests to drivers that had not ended when the image was taken.

A program asks a driver for something, say the next connection to a socket, and waits until that has ended.  Only then
does the kernel write the result: a status, a length and the data.  None of that is in the image.  If the wait just
succeeded, the program would go on with whatever was in that memory before.
"""

import ipaddress
import struct
from typing import List, Optional, Tuple

from ..source import Request
from .base import CONNECTION_REFUSED, IMAGE, PENDING, SUCCESS, USER_LIMIT, Answer, Call, World

READ, WRITE, DIRECTORY, FILE_SYSTEM = 3, 4, 12, 13  # IRP_MJ_*
NOTIFY_CHANGES = 2  # IRP_MN_NOTIFY_CHANGE_DIRECTORY
PIPE_LISTEN = 0x110008  # FSCTL_PIPE_LISTEN
TOO_MANY_CHANGES = 0x10C  # STATUS_NOTIFY_ENUM_DIR: something has changed, and the program has to look what it was
# Requests to sockets.  The driver keeps their number (bits 2 to 9 of the control code) in the request, and uses the
# place of the code itself for other things
CONNECT, NEXT_CONNECTION, ADDRESSES_CHANGE = 1, 3, 45
RECEIVES = (5, 6)  # recv and recvfrom
SOCKETS = {
    CONNECT: "connect", NEXT_CONNECTION: "a connection", 5: "data from the network", 6: "data from the network",
    9: "a socket that is ready", 32: "a connection", ADDRESSES_CHANGE: "a change of the network addresses",
}  # fmt: skip
HOST_ACCEPTS, HOST_ANSWERS, CLIENT_CONNECTS = "host accepts", "host answers", "client connects"
ANSWER = b"A" * 64  # as in nt.file
# Addresses that are reserved for documentation (RFC 5737 and 3849), so that nobody takes them for real ones
CLIENT = bytes((192, 0, 2, 1)), bytes.fromhex("20010db8000000000000000000000001"), 50000


def ending(world: World) -> List[Request]:
    """Requests that must have ended if the wait that the image caught the thread in succeeds.

    A wait for any of several objects is taken to end with the first one.
    """
    return [request for request in world.requests if request.index == 0]


def _about(request: Request) -> str:
    """What the request brings."""
    if request.driver == "\\Driver\\AFD":
        return SOCKETS.get(request.minor, "the network")
    if (request.major, request.code) == (FILE_SYSTEM, PIPE_LISTEN):
        return "a client of a pipe"
    if (request.major, request.minor) == (DIRECTORY, NOTIFY_CHANGES):
        return "a change in a folder"
    return {READ: "data to read", WRITE: "the end of a write"}.get(request.major, "the answer of a driver")


# source: what the 32-bit mswsock.dll 26100 reads after its wait, and what the afd.sys of that build writes
def client(room: int) -> Tuple[bytes, str]:
    """A connection from a client that is made up: its number and the address, and the address as text.

    Nothing if ``room`` is not that for a number and an address of IPv4 or IPv6."""
    old, new, port = CLIENT
    if room == 20:
        return struct.pack("<IH", 1, 2) + struct.pack(">H", port) + old + bytes(8), f"{ipaddress.ip_address(old)}:{port}"
    if room == 32:
        return struct.pack("<IH", 1, 23) + struct.pack(">HI", port, 0) + new + bytes(4), f"[{ipaddress.ip_address(new)}]:{port}"
    return b"", ""


def _offer(request: Request) -> str:
    """The question that another answer to the request leads to."""
    if request.driver != "\\Driver\\AFD" or not 0 < request.status < USER_LIMIT:
        return ""
    if request.minor == NEXT_CONNECTION and client(request.length)[0]:
        return CLIENT_CONNECTS
    if request.minor in RECEIVES and request.buffer and request.length:
        return HOST_ANSWERS
    return HOST_ACCEPTS if request.minor == CONNECT else ""


def _data(request: Request, choice: Optional[str]) -> Tuple[bytes, str]:
    """What the choice brings if it is about this request, and how to call that."""
    if choice == CLIENT_CONNECTS == _offer(request):
        data, name = client(request.length)
        return data, f"a connection from {name} (made up)"
    if choice == HOST_ANSWERS == _offer(request):
        data = ANSWER[: request.length]
        return data, f"{_about(request)} (made up), length={len(data):#x}"
    return b"", _about(request)


def alternatives(c: Call) -> Tuple[str, ...]:
    return tuple(dict.fromkeys(filter(None, map(_offer, ending(c.world)))))


# source: a change in a folder without data: documentation of ReadDirectoryChangesW; a change of the addresses:
# documentation of SIO_ADDRESS_LIST_CHANGE; connect: the same answer as in nt.file
def _result(request: Request, choice: Optional[str]) -> Optional[Tuple[int, int]]:
    """Status and length, None if the request brings data, or if nobody knows what it brings."""
    if not 0 < request.status < USER_LIMIT:
        return None
    if choice and choice == _offer(request):
        return SUCCESS, len(_data(request, choice)[0])
    if request.driver == "\\Driver\\AFD":
        return {CONNECT: (CONNECTION_REFUSED, 0), ADDRESSES_CHANGE: (SUCCESS, 0)}.get(request.minor)
    if (request.major, request.code) == (FILE_SYSTEM, PIPE_LISTEN):
        return SUCCESS, 0
    if (request.major, request.minor) == (DIRECTORY, NOTIFY_CHANGES):
        return TOO_MANY_CHANGES, 0
    return None


# The status block is filled when the request ends.  source: the 32-bit mswsock.dll 26100, for what it reads after its wait
def end(c: Call) -> Answer:
    """Go on after the call that the image caught the thread in, if it is known what its requests bring."""
    requests = ending(c.world)
    target = c.handle(c.args[0]) if c.name == "NtWaitForSingleObject" or "Wait" not in c.name else ""
    results = [_result(request, c.choice) for request in requests]
    if None in results:
        request = requests[results.index(None)]
        return Answer(PENDING, IMAGE, target, f"pending in {request.driver or 'a driver'}", f"thread waits for {_about(request)}")
    for request, (status, length) in zip(requests, results):
        c.write(request.buffer, _data(request, c.choice)[0])
        if request.short:
            c.write(request.status, struct.pack("<II", status, length))
        else:
            c.io_status(request.status, status, length)
    status = SUCCESS if "Wait" in c.name else results[0][0]  # a wait returns which object ended it
    return c.assume(status, target=target, detail=f"{_data(requests[0], c.choice)[1]}, status {results[0][0]:#x}")
