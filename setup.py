from __future__ import annotations

import sys
from setuptools import Extension, setup

extra_compile_args = ["/O2"] if sys.platform == "win32" else ["-O3"]
extra_link_args = [] if sys.platform in {"win32", "darwin"} else ["-lm"]

ext_modules = [
    Extension(
        name="fast_ipaddress._omega_cext",
        sources=["csrc/omega_cext.c"],
        depends=["csrc/ipv6_lpm.inc"],
        extra_compile_args=extra_compile_args,
        extra_link_args=extra_link_args,
    )
]

setup(ext_modules=ext_modules)
