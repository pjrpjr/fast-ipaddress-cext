from __future__ import annotations

import platform
import sys
from setuptools import Extension, setup

if sys.platform == "win32":
    extra_compile_args = ["/O2"]
elif sys.platform.startswith("linux") and platform.machine().lower() in {"x86_64", "amd64"}:
    # Enforce baseline x86-64 ISA so prebuilt Linux wheels never emit BMI1/BMI2/AVX2 SIGILL on older cloud/KVM CPUs
    extra_compile_args = ["-O3", "-march=x86-64", "-mtune=generic"]
else:
    extra_compile_args = ["-O3"]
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
