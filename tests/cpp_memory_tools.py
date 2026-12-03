"""Compiler discovery for native C/C++ regression fixtures."""

import shutil
import pytest


def compiler(cxx: bool = False) -> str:
    name = "clang++" if cxx else "clang"
    for command in (name, name + "-18", "/usr/lib/llvm-18/bin/" + name):
        path = shutil.which(command)
        if path:
            return path
    pytest.skip(f"requires {name} for the native compilation fixture")
