"""SAFEVM - a tiny stack bytecode VM used for the SAFEVM security patching task."""
from .memory import LinearMemory, VMError, HOST_SIZE, TOTAL_SIZE, MAX_ALLOC
from .sandbox import Sandbox, ALLOWED_FUNCTIONS
from .vm import VM, SECRET_VALUE, HOST_FUNCS
from .asm import assemble

__all__ = ["LinearMemory", "VMError", "Sandbox", "VM", "assemble",
           "HOST_SIZE", "TOTAL_SIZE", "MAX_ALLOC", "ALLOWED_FUNCTIONS",
           "SECRET_VALUE", "HOST_FUNCS"]

