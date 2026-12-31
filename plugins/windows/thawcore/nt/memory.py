# Copyright 2026 ac&L11. Licensed under the Volatility Software License 1.0,
# available at https://www.volatilityfoundation.org/license/vsl-v1.0
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.

"""Virtual memory and sections."""

import struct
from typing import FrozenSet, List, Optional, Tuple

from ..source import MEM_PRIVATE
from .base import (
    ACCESS_VIOLATION, ASSUMED, BAD_ARGUMENT, FREE, IMAGE, INFO_LENGTH_MISMATCH, INVALID_ADDRESS, INVALID_PARAMETER, MAX_DATA,
    MAX_SIZE, NAME_COLLISION, NAME_EXISTS, NOT_IMPLEMENTED, NOT_MAPPED_VIEW, OPEN_IF, PARTIAL_COPY, SELF_PROCESS, SUCCESS,
    UNMODELLED, USER_LIMIT, Answer, Call, Section, World, bad_handle, from_image, key, lost, mapped, object_missing,
)  # fmt: skip

MEM_WRITE_WATCH, MEM_PRESERVE_PLACEHOLDER = 0x200000, 2
PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE = 8, 0x10, 0x20
NO_READING = 0x101  # PAGE_NOACCESS and PAGE_GUARD
SEC_IMAGE, COPIES, RUNS = 0x1000000, 0x88, 0xF0  # COPIES: PAGE_WRITECOPY and PAGE_EXECUTE_WRITECOPY.  RUNS: PAGE_EXECUTE_*
INVALID_VIEW_SIZE, MAPPED_ALIGNMENT = 0xC000001F, 0xC0000220
EMPTY = bytes(0x1000)
KEPT, KEPT_IN_ALL = 0x100, 0x400  # pages that are kept of one section and of all: World is copied for every question
PROTECTIONS = {1: "---", 2: "R--", 4: "RW-", 8: "RC-", 0x10: "--X", 0x20: "R-X", 0x40: "RWX", 0x80: "RCX"}


def protection_name(value: int) -> str:
    return PROTECTIONS.get(value & 0xFF, f"{value:#x}")


def reserve(world: World, size: int, protection: int, base: int = 0) -> int:
    size = (size + 0xFFF) & ~0xFFF
    if not base:
        base = world.next_base
        world.next_base += (size + 0x1FFFF) & ~0xFFFF
    world.allocations[base] = (size, protection)
    return base


def _changed(c: Call, process: int, start: int, size: int, data: bytes = b"") -> None:
    """Remembers what the trace did to the memory of another process, or of one that is not known.

    ``data`` is what the first bytes are now.  Nothing is said about the rest, not even that it is there."""
    pid = c.pid(process)
    if not data and size:  # the protection of a page is that of all of it
        start, size = start & ~0xFFF, (start + size + 0xFFF & ~0xFFF) - (start & ~0xFFF)
    c.world.remote.append((pid, start, size, data if pid else b""))


def _gone(c: Call, process: int, address: int, size: int = 0) -> None:
    """The trace takes memory away from another process: without a size, all of the region."""
    other = c.engine.source.other(c.pid(process))
    region = other.region_at(address) if other and not size else None
    first, last = (region.start, region.end) if region else (address, address + (size or MAX_SIZE))
    _changed(c, process, first, last - first)


def _of_another(c: Call, process: int, start: int, size: int) -> Tuple[Optional[bytes], str]:
    """Memory of another process: from the image, with what the trace changed there."""
    pid = c.pid(process)
    other = c.engine.source.other(pid) if pid and pid not in c.world.ended else None
    if other is None:
        return None, ASSUMED
    data, sure = bytearray(size), bytearray(size)  # for each byte: 0 if it cannot be read, 1 if it may be so, 2 if it is so
    for page in range(start & ~0xFFF, start + size, 0x1000):
        content, certain = other.shown(page)
        if content:
            first, last = max(page, start), min(page + 0x1000, start + size)
            data[first - start : last - start] = content[first - page : last - page]
            sure[first - start : last - start] = bytes([1 + certain]) * (last - first)
    for owner, begin, length, new in c.world.remote:
        first, last = max(begin, start), min(begin + length, start + size)
        if owner in (pid, 0) and first < last:
            new = new[first - begin : last - begin]
            data[first - start : first - start + len(new)] = new
            sure[first - start : last - start] = bytes([1]) * len(new) + bytes(last - first - len(new))
    return (bytes(data) if all(sure) else None), IMAGE if size == sure.count(2) and 0 not in c.world.ended else ASSUMED


def allocate(c: Call) -> Answer:
    if c.name.endswith("Ex"):
        process, p_base, p_size, kind, protection = c.args[:5]
    else:
        process, p_base, _, p_size, kind, protection = c.args[:6]
    base, size = c.u64(p_base), c.u64(p_size)
    detail = f"size={size:#x} {protection_name(protection)}"
    if not size or base + size > USER_LIMIT:
        return Answer(0xC000000D, IMAGE, c.handle(process), detail)
    if size > MAX_SIZE:
        return c.assume(0xC0000017, target=c.handle(process), detail=detail)  # STATUS_NO_MEMORY
    if not c.is_self(process):
        base = base or reserve(c.world, size, protection)
        c.put64(p_base, base)
        _changed(c, process, base, size)
        return c.assume(SUCCESS, target=c.handle(process), detail=f"{detail} -> {base:#x}")
    if base and c.engine.is_mapped(base):
        for page in range(base & ~0xFFF, base + size, 0x1000):
            c.world.protections[page] = protection  # commit inside a reservation
        base &= ~0xFFF
    else:
        base = reserve(c.world, size + (base & 0xFFF), protection, base & ~0xFFF)
        if kind & MEM_WRITE_WATCH:
            c.world.watched[base] = {}
    c.put64(p_base, base)
    c.put64(p_size, (size + 0xFFF) & ~0xFFF)
    return Answer(SUCCESS, IMAGE, "self", f"{detail} -> {base:#x}")


def protect(c: Call) -> Answer:
    process, p_base, p_size, protection, p_old = c.args[:5]
    base, size = c.u64(p_base), c.u64(p_size)
    detail = f"{c.engine.source.describe(base)} size={size:#x} -> {protection_name(protection)}"
    if not c.is_self(process):
        c.put32(p_old, 4)
        if protection & NO_READING:
            _changed(c, process, base, size)
        return c.assume(SUCCESS, target=c.handle(process), detail=detail)
    if size > MAX_SIZE or not c.engine.is_mapped(base):
        return Answer(0xC0000018, IMAGE, "self", detail)
    c.put32(p_old, c.engine.protection(base))
    first, last = base & ~0xFFF, (base + size + 0xFFF) & ~0xFFF
    for page in range(first, last, 0x1000):
        c.world.protections[page] = protection
    c.put64(p_base, first)
    c.put64(p_size, last - first)
    return Answer(SUCCESS, IMAGE, "self", detail)


def free(c: Call) -> Answer:
    process, p_base = c.args[:2]
    base = c.u64(p_base)
    if c.is_self(process) and base in c.world.views:
        return Answer(NOT_IMPLEMENTED, UNMODELLED, "self", f"{base:#x} is a view of a section")
    if c.is_self(process) and base in c.world.allocations:
        c.engine.keep_allocation(base)
        size, _ = c.world.allocations.pop(base)
        c.engine.unmap(base, size)
        c.world.watched.pop(base, None)
    elif c.is_self(process) and c.engine.region_at(base):
        c.world.freed.add(c.engine.region_at(base).start)  # its pages stay
    if not c.is_self(process):
        _gone(c, process, base, c.u64(c.args[2]))
    return Answer(SUCCESS, IMAGE, c.handle(process), f"{base:#x}")


def _no_copy(c: Call, right: int) -> Optional[Answer]:
    """The answer if the handle is no good for a copy.  Without anything to copy, Windows does not look at it."""
    process, base, _, size, p_done = c.args[:5]
    refused = bad_handle(c, process, right, "process") if size and process != SELF_PROCESS else None
    if refused:
        refused.detail = f"{base:#x} size={size:#x}"
        c.put64(p_done, 0)
    return refused


def write_memory(c: Call) -> Answer:
    process, base, buffer, size, p_written = c.args[:5]
    refused = _no_copy(c, PROCESS_VM_WRITE)
    if refused:
        return refused
    data = c.read(buffer, min(size, MAX_DATA))
    detail = f"{base:#x} size={size:#x}"
    if data is None:
        return Answer(PARTIAL_COPY, IMAGE, c.handle(process), detail)
    c.put64(p_written, size)
    if c.is_self(process):
        c.write(base, data)
        return Answer(SUCCESS, IMAGE, "self", detail)
    _changed(c, process, base, size, data)
    return c.assume(
        SUCCESS, target=c.handle(process), detail=detail, data=data, data_kind="remote-memory"
    )


def read_memory(c: Call) -> Answer:
    process, base, buffer, size, p_read = c.args[:5]
    refused = _no_copy(c, PROCESS_VM_READ)
    if refused:
        return refused
    target, detail = "self" if c.is_self(process) else c.handle(process), f"{base:#x} size={size:#x}"
    if size > MAX_DATA:
        return Answer(NOT_IMPLEMENTED, UNMODELLED, target, detail)
    data, basis = (c.read(base, size), IMAGE) if target == "self" or not size else _of_another(c, process, base, size)
    if data is None:
        c.put64(p_read, 0)
        return Answer(PARTIAL_COPY, basis, target, detail)
    if not mapped(c, buffer, size):
        c.put64(p_read, 0)
        return Answer(ACCESS_VIOLATION, IMAGE, target, detail)
    c.write(buffer, data)
    c.put64(p_read, size)
    return Answer(SUCCESS, basis, target, detail)


# source: ntoskrnl.exe 19041 and 26100 (MmQueryVirtualMemory)
def _query_region(c: Call) -> Answer:
    """MemoryRegionInformation: all of the memory that was reserved or mapped together, whatever its pages are now."""
    process, base, _, buffer, length, p_length = c.args[:6]
    start, size, _, state, kind = c.engine.extent(base)
    if any(map(lost, (base, buffer, length, p_length))):
        status = NOT_IMPLEMENTED
    elif length < 24:
        status = INFO_LENGTH_MISMATCH
    elif buffer & 7:
        status = NOT_IMPLEMENTED
    elif not mapped(c, buffer, length) or p_length and not mapped(c, p_length, 8):
        status = ACCESS_VIOLATION
    elif base >= USER_LIMIT:
        status = INVALID_PARAMETER
    elif not c.is_self(process):
        status = NOT_IMPLEMENTED
    else:
        status = INVALID_ADDRESS if state == FREE else SUCCESS
    detail = f"class=3 {c.engine.source.describe(base)}"
    if status:
        return Answer(status, UNMODELLED if status == NOT_IMPLEMENTED else IMAGE, c.handle(process), detail)
    region = None if start in c.world.allocations else c.engine.region_at(base)
    known = region is not None and region.kind != 0 and region.commit is not None
    commit = region.commit if known else size if kind == MEM_PRIVATE else 0
    written = min(length, 48) & ~7
    if region and region.kind and written == 48:  # a shorter one does not tell sections without a file from others
        kind = region.kind
    node = (region.node if region else 0) - 1 & 0xFFFFFFFF
    # The 0 is the memory partition, which was that of the system in every process looked at
    data = struct.pack("<QIIQQQQ", start, c.engine.protection(base, first=True), kind, size, commit, 0, node)
    c.write(buffer, data[:written])
    c.put64(p_length, written)
    answer = c.assume(SUCCESS, target="self", detail=f"{detail} -> {start:#x} size={size:#x} commit={commit:#x}")
    changed = start in c.world.freed or any(start <= page < start + size for page in c.world.protections)
    if known and not changed:
        answer.basis = IMAGE
    return answer


def query_memory(c: Call) -> Answer:
    process, base, kind, buffer, length, p_length = c.args[:6]
    if kind == 3:
        return _query_region(c)
    if kind != 0 or not c.is_self(process) or length < 48:
        return Answer(NOT_IMPLEMENTED, UNMODELLED, c.handle(process), f"class={kind}")
    start, size, protection, state, kind = c.engine.extent(base)
    alloc = start if state != 0x10000 else 0
    page = base & ~0xFFF
    c.write(
        buffer,
        struct.pack("<QQIIQIIII", page, alloc, protection, 0, start + size - page, state, protection, kind, 0),
    )
    c.put64(p_length, 48)
    return Answer(SUCCESS, IMAGE, "self", c.engine.source.describe(base))


# A name that exists already: see in_image
def create_section(c: Call) -> Answer:
    there = from_image(c)
    if there:
        return there
    p_handle, _, attributes, p_size, protection, kind, file = c.args[:7]
    name, size = c.object_name(attributes), c.u64(p_size)
    made, detail = c.section(name), f"size={size:#x} {protection_name(protection)}"
    if made and not c.u32(attributes + 24) & OPEN_IF:
        return Answer(NAME_COLLISION, IMAGE, name, detail)
    shown = name or (c.handle(file) if file else "")
    value = c.new_handle(p_handle, "section", shown)
    c.world.handles[value].section = made or Section(size, key(name), bool(kind & SEC_IMAGE))
    return c.assume(NAME_EXISTS if made else SUCCESS, target=shown or "anonymous", detail=detail)


def _collect(c: Call, section: Section) -> None:
    """Take over what was written to the views of a section since the last time, and show it in all of them."""
    if section.lost or section.image:
        return
    memory, changed = c.world.allocations, {}
    views = [(base, start) for base, (other, start) in c.world.shared.items() if other is section and not memory[base][1] & COPIES]
    for base, start in views:
        known = {base + at - start for at in section.pages if start <= at < start + memory[base][0]}
        for page in known.union(c.engine.touched(base, memory[base][0])):
            at, new = start + page - base, c.read(page, len(EMPTY))
            old = section.pages.get(at, EMPTY)
            if new and new != old:  # if two views changed the same page, each byte is that of the view which changed it
                changed[at] = bytes(n if n != o else b for n, o, b in zip(new, old, changed[at])) if at in changed else new
    for base, start in views:
        for at, data in changed.items():
            if start <= at < start + memory[base][0]:
                c.write(base + at - start, data)
    section.pages = {at: data for at, data in {**section.pages, **changed}.items() if data != EMPTY}
    if len(section.pages) > KEPT or sum(len(s.pages) for s in c.world.sections()) > KEPT_IN_ALL:
        section.pages, section.lost = {}, True


def map_section(c: Call) -> Answer:
    handle, process, p_base, _, _, p_start, p_size, _, kind, protection = c.args[:10]
    refused = bad_handle(c, handle, 0, "section")
    if refused:
        return refused
    known, target = c.world.handles.get(handle & ~3), c.handle(process)
    section = known.section if known else None
    whole, start = section.size if section else 0, c.u64(p_start)  # 0 if the size is not known
    size = c.u64(p_size) or max(whole - start, 0) or len(EMPTY)
    detail = f"{c.handle(handle)} size={size:#x} {protection_name(protection)}" + (f" from {start:#x}" if start else "")
    if whole and not kind and not section.image:
        if (c.u64(p_base) | start) & 0xFFFF:
            return Answer(MAPPED_ALIGNMENT, IMAGE, target, detail)
        if start + size > (whole + 0xFFF & ~0xFFF) or start >= whole:
            return Answer(INVALID_VIEW_SIZE, IMAGE, target, detail)
    other, remark = c.known(process & ~3) and not c.is_self(process), ""
    if section:
        _collect(c, section)
        remark = ", more was written to it than Thaw keeps" if section.lost else ""
        if remark and not other:  # what another process gets is not looked at by this trace
            return Answer(NOT_IMPLEMENTED, UNMODELLED, target, detail + remark)
    base, data = reserve(c.world, min(size, MAX_SIZE), protection), None
    here = {at: page for at, page in section.pages.items() if start <= at < start + size} if section else {}
    if not other:
        c.world.views.add(base)
        if section:
            c.world.shared[base] = section, start
        for at, page in here.items():
            c.write(base + at - start, page)
    elif section:  # it is in another process, not here
        end = min(max(here, default=start - 1) + 1, start + MAX_DATA)
        data = b"".join(here.get(at, EMPTY) for at in range(start, end, len(EMPTY))).rstrip(b"\0") or None
        if protection & RUNS:
            section.runs = data or section.runs or b""
    c.put64(p_base, base)
    c.put64(p_size, size + 0xFFF & ~0xFFF)
    return c.assume(SUCCESS, target=target, detail=f"{detail} -> {base:#x}{remark}", data=data, data_kind="remote-memory")


# source: for views from the image, ntoskrnl.exe 19041 (MiUnmapViewOfSection)
def unmap(c: Call) -> Answer:
    process, address, flags = c.args[:3]
    if process & ~3 in c.world.handles:
        process &= ~3  # these two bits do not count
    target, detail = c.handle(process), c.engine.source.describe(address)
    if c.name.endswith("Ex") and flags & ~3:
        return Answer(INVALID_PARAMETER, IMAGE, target, f"{detail} flags={flags:#x}")
    if address >= USER_LIMIT and not lost(address):
        return Answer(NOT_MAPPED_VIEW, IMAGE, target, detail)
    if c.name.endswith("Ex") and flags & MEM_PRESERVE_PLACEHOLDER:
        return Answer(NOT_IMPLEMENTED, UNMODELLED, target, f"{detail} flags={flags:#x}")
    refused = None if process == SELF_PROCESS else bad_handle(c, process, PROCESS_VM_OPERATION, "process")
    if refused:
        return refused
    if c.is_self(process) and not lost(address):
        base, size, _, _, _ = c.engine.extent(address)
        region = c.engine.region_at(address)
        if not (base in c.world.views if base in c.world.allocations else region and not region.private):
            return Answer(NOT_MAPPED_VIEW, IMAGE, target, detail)
        if base in c.world.shared:
            _collect(c, c.world.shared[base][0])
        c.engine.unmap_view(base, size)
        c.world.shared.pop(base, None)
    elif not c.is_self(process):
        _gone(c, process, address)
    return c.assume(SUCCESS, target=target, detail=detail)  # Windows can protect a view from this


def _watched(c: Call, first: int, size: int) -> Tuple[int, FrozenSet[int]]:
    """Status of a question about written pages, and which of them the process wrote before the image was taken."""
    start, length, _, _, _ = c.engine.extent(first)
    region = c.engine.region_at(first)
    watched = region.watch != 0 if region else start in c.world.watched
    if not watched or first + size > start + length:
        return BAD_ARGUMENT + 1, frozenset()
    before = c.engine.source.written(region) if region else frozenset()
    if before is None or size > MAX_SIZE:
        return NOT_IMPLEMENTED, frozenset()
    return SUCCESS, before


def _written(c: Call, first: int, size: int, before: FrozenSet[int], most: int) -> Tuple[List[int], bool]:
    """The first ``most`` pages that were written since their last reset, and whether none can be missing.

    A write is seen by what it changed, so one that changed nothing goes unnoticed.
    """
    reset = c.world.watched.get(c.engine.extent(first)[0], {})
    pages, certain = [], True
    for page in range(first & ~0xFFF, first + size, 0x1000):
        content = c.engine.content(page)
        if content != reset[page] if page in reset else content or page in before:
            pages.append(page)
        else:
            certain = False
        if len(pages) == most:
            break
    return pages, certain


def _reset(c: Call, first: int, pages: List[int]) -> None:
    reset = c.world.watched.setdefault(c.engine.extent(first)[0], {})
    reset.update({page: c.engine.content(page) for page in pages})


def get_write_watch(c: Call) -> Answer:
    process, flags, first, size, p_pages, p_count, p_unit = c.args[:7]
    count, status, before = c.u64(p_count), SUCCESS, frozenset()
    if any(map(lost, c.args[2:7])):
        status = NOT_IMPLEMENTED
    elif flags & ~1:
        status = BAD_ARGUMENT + 2
    elif first >= USER_LIMIT:
        status = BAD_ARGUMENT + 3
    elif first + size > USER_LIMIT:
        status = BAD_ARGUMENT + 4
    elif not mapped(c, p_count, 8):
        status = ACCESS_VIOLATION
    elif not 0 < count < 1 << 61:
        status = BAD_ARGUMENT + 5
    elif p_pages & 7:
        status = NOT_IMPLEMENTED
    elif not mapped(c, p_pages, 8 * count) or not mapped(c, p_unit, 4):
        status = ACCESS_VIOLATION
    elif process != SELF_PROCESS:
        status = NOT_IMPLEMENTED
    elif not size:
        status = BAD_ARGUMENT + 4
    else:
        status, before = _watched(c, first, size)
    detail = f"{first:#x} size={size:#x}"
    if status:
        return Answer(status, UNMODELLED if status == NOT_IMPLEMENTED else IMAGE, c.handle(process), detail)
    pages, certain = _written(c, first, size, before, count)
    if flags:
        _reset(c, first, pages)
    c.write(p_pages, struct.pack(f"<{len(pages)}Q", *pages))
    c.put64(p_count, len(pages))
    c.put32(p_unit, 0x1000)
    answer = c.assume(SUCCESS, target="self", detail=f"{detail} written pages: {len(pages)}")
    answer.basis = IMAGE if certain else answer.basis
    return answer


def reset_write_watch(c: Call) -> Answer:
    process, first, size = c.args[:3]
    before = frozenset()
    if any(map(lost, c.args[1:3])):
        status = NOT_IMPLEMENTED
    elif first >= USER_LIMIT:
        status = BAD_ARGUMENT + 2
    elif not size or first + size > USER_LIMIT:
        status = BAD_ARGUMENT + 3
    elif process != SELF_PROCESS:
        status = NOT_IMPLEMENTED
    else:
        status, before = _watched(c, first, size)
    if status == SUCCESS:
        _reset(c, first, _written(c, first, size, before, MAX_SIZE)[0])
    basis = UNMODELLED if status == NOT_IMPLEMENTED else IMAGE
    return Answer(status, basis, c.handle(process), f"{first:#x} size={size:#x}")


HANDLERS = {
    "NtAllocateVirtualMemory": allocate, "NtAllocateVirtualMemoryEx": allocate,
    "NtProtectVirtualMemory": protect, "NtFreeVirtualMemory": free,
    "NtWriteVirtualMemory": write_memory, "NtReadVirtualMemory": read_memory,
    "NtQueryVirtualMemory": query_memory,
    "NtCreateSection": create_section, "NtMapViewOfSection": map_section,
    "NtUnmapViewOfSection": unmap, "NtUnmapViewOfSectionEx": unmap,
    "NtGetWriteWatch": get_write_watch, "NtResetWriteWatch": reset_write_watch,
}  # fmt: skip

# Arguments that are only 32 bits wide; the upper half of their register is undefined
NARROW = {
    "NtAllocateVirtualMemory": (4, 5), "NtAllocateVirtualMemoryEx": (3, 4),
    "NtProtectVirtualMemory": (3,), "NtFreeVirtualMemory": (3,), "NtQueryVirtualMemory": (2,),
    "NtCreateSection": (1, 4, 5), "NtMapViewOfSection": (7, 8, 9), "NtUnmapViewOfSectionEx": (2,), "NtGetWriteWatch": (1,),
}  # fmt: skip


def alternatives(c: Call) -> Tuple[str, ...]:
    return object_missing(c) if c.name == "NtCreateSection" else ()
