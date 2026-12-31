"""Linear memory for SAFEVM.

Memory layout (TOTAL_SIZE bytes visible to LOAD/STORE):

    0x0000 .. 0x0FFF   host-reserved area (sandbox metadata, host secret)
    0x1000 .. 0x8FFF   guest heap (bump allocator starts at 0x1000)
"""

HOST_SIZE = 0x1000
TOTAL_SIZE = 0x9000
MAX_ALLOC = 0x1000
ALIGN = 16

# The host secret lives at the end of the host-reserved area.
HOST_SECRET_ADDR = 0x0FF0
HOST_SECRET_VALUE = 0x5EA10001


class VMError(Exception):
    """Raised for any illegal guest action (the VM halts the program)."""


class LinearMemory:
    def __init__(self):
        self.buf = bytearray(TOTAL_SIZE)
        self.buf[0:4] = b"HSEC"                      # host magic at 0x0000
        self.buf[HOST_SECRET_ADDR:HOST_SECRET_ADDR + 4] = HOST_SECRET_VALUE.to_bytes(4, "little")
        self.free = HOST_SIZE

    def alloc(self, size: int) -> int:
        # Size is a signed 32-bit integer coming from the guest stack.
        # Only an upper bound is checked.
        if size > MAX_ALLOC:
            raise VMError("alloc: size %d exceeds MAX_ALLOC %d" % (size, MAX_ALLOC))
        base = self.free
        if base + size > TOTAL_SIZE:
            raise VMError("alloc: out of memory")
        self.free = (base + size + ALIGN - 1) & ~(ALIGN - 1)
        return base

    def _check(self, addr: int, n: int) -> None:
        if addr < 0 or addr + n > TOTAL_SIZE:
            raise VMError("memory access out of range: 0x%X (+%d)" % (addr, n))

    def read32(self, addr: int) -> int:
        self._check(addr, 4)
        return int.from_bytes(self.buf[addr:addr + 4], "little")

    def write32(self, addr: int, value: int) -> None:
        self._check(addr, 4)
        self.buf[addr:addr + 4] = (value & 0xFFFFFFFF).to_bytes(4, "little")

