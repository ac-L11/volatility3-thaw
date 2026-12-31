"""Thread pool callbacks, found in memory laid out like ntdll does it."""
import struct

import pytest
from thawcore import threadpool

TABLES = {0x7FFA_1017_0000 + 0x20 * i: kind for i, kind in enumerate(threadpool.KINDS)}
MEMBER = {"Refcount": 0, "VFuncs": 8, "Callback": 80, "Context": 88, "Pool": 144, "PoolObjectLinks": 152}
STARTS = {"timer": 0, "wait": 0, "work": 0, "io": 0, "alpc": 72}
WRAPPER = 0x7FFA_1003_AA90
LAYOUT = threadpool.Layout(TABLES, MEMBER, STARTS, {"Inserted": 352, "DueTime": 328, "Period": 348}, {WRAPPER: 1})
HEAP, POOL, CODE = 0x500000, 0x500800, 0x1F0000


class Heap:
    def __init__(self):
        self.data = bytearray(0x1000)

    def read(self, address, size):
        offset = address - HEAP
        return bytes(self.data[offset : offset + size]) if 0 <= offset <= len(self.data) - size else None

    def put(self, address, fmt, *values):
        struct.pack_into(fmt, self.data, address - HEAP, *values)

    def add(self, kind, address, callback=CODE, context=0xC0, linked=True):
        member = address + STARTS[kind]
        table = next(a for a, k in TABLES.items() if k == kind)
        self.put(member, "<IIQ", 1, 0, table)
        self.put(member + 80, "<QQ", callback, context)
        self.put(member + 144, "<Q", POOL)
        links = member + 152
        self.put(links, "<QQ", *(links, links) if linked else (0, 0))

    def find(self, pieces=1):
        size = len(self.data) // pieces
        chunks = [(HEAP + i, bytes(self.data[i : i + size])) for i in range(0, len(self.data), size)]
        return list(threadpool.find(chunks, self.read, LAYOUT))


@pytest.mark.parametrize("kind", threadpool.KINDS)
def test_every_kind_is_found_with_its_arguments(kind):
    heap = Heap()
    heap.add(kind, HEAP + 0x100)
    (found,) = heap.find(pieces=4)
    assert (found.kind, found.address, found.callback) == (kind, HEAP + 0x100, CODE)
    assert found.arguments == (None, 0xC0, 0 if kind == "io" else HEAP + 0x100, 0)


def test_freed_objects_and_stale_copies_are_ignored():
    heap = Heap()
    heap.add("timer", HEAP + 0x100, linked=False)
    heap.add("work", HEAP + 0x400)
    heap.put(HEAP + 0x400, "<I", 0)  # no references left
    heap.add("wait", HEAP + 0xA00)
    heap.put(HEAP + 0xA00 + 152, "<Q", 0xDEAD_0000)  # its neighbour is gone
    assert heap.find() == []


def test_schedule_of_a_timer():
    heap = Heap()
    heap.add("timer", HEAP + 0x100)
    heap.put(HEAP + 0x100 + 328, "<q", 12345)
    heap.put(HEAP + 0x100 + 348, "<IB", 500, 1)
    (found,) = heap.find()
    assert (found.armed, found.due, found.period) == (True, 12345, 500)


def test_older_timer_functions_are_unwrapped():
    heap = Heap()
    heap.add("timer", HEAP + 0x100, callback=WRAPPER, context=HEAP + 0xE00)
    heap.put(HEAP + 0xE00 + 0x20, "<QQ", CODE + 0x40, 0xABC)
    (found,) = heap.find()
    assert (found.callback, found.arguments) == (CODE + 0x40, (0xABC, 1))


def test_ntdll_pointers_without_an_object_are_harmless():
    heap = Heap()
    for index, table in enumerate(TABLES):
        heap.put(HEAP + 0x20 * index, "<Q", table)  # at the very start: the object would begin before the heap
    assert heap.find() == []


def test_the_pool_of_a_32bit_program():
    tables = {0x7711_0000 + 0x10 * i: kind for i, kind in enumerate(threadpool.KINDS)}
    member = {"Refcount": 0, "VFuncs": 4, "Callback": 48, "Context": 52, "Pool": 92, "PoolObjectLinks": 96}
    wrapper = 0x7707_BD80
    layout = threadpool.Layout(tables, member, {**STARTS, "alpc": 48}, {"Inserted": 220, "DueTime": 200, "Period": 216}, {wrapper: 1}, 4)
    heap = Heap()

    def add(address, callback, context):
        heap.put(address, "<II", 1, 0x7711_0000)
        heap.put(address + 48, "<II", callback, context)
        heap.put(address + 92, "<III", POOL, address + 96, address + 96)
        heap.put(address + 200, "<q", 99)
        heap.put(address + 220, "<B", 1)

    add(HEAP + 0x100, CODE, 0xC0)
    add(HEAP + 0x400, wrapper, HEAP + 0xE00)
    heap.put(HEAP + 0xE00 + 0x10, "<II", CODE + 0x40, 0xABC)
    first, second = threadpool.find([(HEAP, bytes(heap.data))], heap.read, layout)
    assert (first.callback, first.arguments, first.due, first.armed) == (CODE, (None, 0xC0, HEAP + 0x100, 0), 99, True)
    assert (second.callback, second.arguments) == (CODE + 0x40, (0xABC, 1))
