from glob import glob
from setuptools import setup
from setuptools.command.build_ext import build_ext as _build_ext
import os
import subprocess
import sys

import sysconfig

import nanobind
from setuptools import Extension

LLVM_PREFIX_NAME = "NYXSTONE_LLVM_PREFIX"

# Fallback for LLVM installs without llvm-config (for example the libraries that ci/build-llvm.sh builds).
# All three are optional when NYXSTONE_LLVM_PREFIX points at a directory with include/ and lib/.
LLVM_INCLUDE_DIR_NAME = "NYXSTONE_LLVM_INCLUDE_DIR"
LLVM_LIB_DIR_NAME = "NYXSTONE_LLVM_LIB_DIR"
# Space or semicolon separated library names (LLVMCore, no -l prefix, no .lib/.a suffix).
# Default: every LLVM*.lib / libLLVM*.a in the library directory except the C API import library.
LLVM_LIBS_NAME = "NYXSTONE_LLVM_LIBS"
# Space or semicolon separated extra system libraries for the fallback mode.
# Default on Windows: the system libraries LLVM 20 needs. On Linux: pthread, dl, m and rt. On macOS: none.
LLVM_SYSTEM_LIBS_NAME = "NYXSTONE_LLVM_SYSTEM_LIBS"

# Set to 1 to link libzstd (and libz) from their static archives where one is found next to the
# shared library. Without it a wheel needs auditwheel/delocate to vendor the shared copies.
STATIC_SYSTEM_LIBS_NAME = "NYXSTONE_STATIC_SYSTEM_LIBS"

# Set to 1 on Linux to link libstdc++ and libgcc statically (-static-libstdc++ -static-libgcc).
# musllinux has no manylinux-style allowance for libstdc++.so.6, so auditwheel would otherwise copy
# libstdc++ and libgcc_s into the wheel (about 2.5 MB).
STATIC_LIBCXX_NAME = "NYXSTONE_STATIC_LIBCXX"

# Commands that only collect metadata or pack sources do not need LLVM.
METADATA_ONLY_COMMANDS = {"sdist", "egg_info", "dist_info"}


def _split_list(value: str) -> list[str]:
    return [item for item in value.replace(";", " ").split() if item]


def _run(cmd: list[str]) -> str:
    return subprocess.run(cmd, capture_output=True).stdout.decode("utf-8").strip()


def resolve_archives(libraries: list[str], lib_dir: str, extra_objects: list[str]):
    """Turns -lLLVMxxx into the full path of the static archive found in lib_dir.

    Passing the archives by path keeps the LLVM lib directory out of the linker search path. A search
    path that contains libunwind.dylib or libc++.dylib (Homebrew LLVM) makes the linker bind the
    module to those copies, and the wheel then only works on the machine that built it.
    """
    kept = []
    resolved = []
    for lib in libraries:
        for name in (f"lib{lib}.a", f"{lib}.lib"):
            candidate = os.path.join(lib_dir, name)
            if lib.startswith("LLVM") and os.path.isfile(candidate):
                resolved.append(candidate)
                break
        else:
            kept.append(lib)
    return kept, resolved + extra_objects


class ValidLLVMConfig:
    def __init__(self):
        llvm_config = (
            os.path.join(os.getenv(LLVM_PREFIX_NAME), "bin/llvm-config")
            if os.getenv(LLVM_PREFIX_NAME) != None
            else "llvm-config"
        )

        try:
            version = subprocess.run(
                [llvm_config, "--version"], capture_output=True
            ).stdout.decode("utf-8")
        except FileNotFoundError as e:
            print(f"Could not find llvm-config in ${LLVM_PREFIX_NAME} or $PATH")
            exit(1)

        major_version = int(version.split(".")[0])

        if major_version < 15 or major_version > 23:
            print(
                f"LLVM Major version must be in the range 15-23, found {major_version}! Set the environment variable ${LLVM_PREFIX_NAME} to tell nyxstone about the install location of LLVM."
            )
            exit(1)

        # check if we need to link dynamically
        self.link_dynamic = False

        lib_output = subprocess.run(
            [
                llvm_config,
                "--link-static",
                "--libs",
            ],
            capture_output=True,
            check=False,
        )

        if lib_output.returncode != 0:
            print("No static libs found, linking dynamically")
            self.link_dynamic = True

        self.config = llvm_config

    def get_llvm_libraries(self) -> (list[str], str, list[str]):
        lib_output = subprocess.run(
            [
                self.config,
                "--link-static" if not self.link_dynamic else "--link-shared",
                "--system-libs",
                "--libs",
                "core",
                "mc",
                "all-targets",
            ],
            capture_output=True,
        )

        libraries = []
        extra_objects = []
        for token in lib_output.stdout.decode("utf-8").split():
            if token.startswith("-l"):
                libraries.append(token[2:])
            elif token.startswith("-L"):
                pass
            elif token.endswith((".a", ".so", ".dylib", ".lib")) or os.path.isabs(token):
                # llvm-config prints absolute paths for system libraries it found itself
                extra_objects.append(token)

        lib_location = (
            subprocess.run([self.config, "--ldflags"], capture_output=True)
            .stdout.decode("utf-8")
            .split(" ")[0]
            .replace("\n", "")  # remove trailing '\n'
            .replace("-L", "")  # remove leading -L re-added by pybind
            .strip()  # strip trailing whitespace
        )

        if not self.link_dynamic:
            libraries, extra_objects = resolve_archives(libraries, lib_location, extra_objects)

        return libraries, lib_location, extra_objects

    def get_llvm_include_dir(self) -> str:
        llvm_include_dir = (
            subprocess.run([self.config, "--includedir"], capture_output=True)
            .stdout.decode("utf-8")
            .replace("\n", "")
            .strip()
        )

        return llvm_include_dir


class ManualLLVMConfig:
    """LLVM without llvm-config: headers and libraries are found by directory."""

    def __init__(self):
        prefix = os.getenv(LLVM_PREFIX_NAME)
        self.include_dir = os.getenv(LLVM_INCLUDE_DIR_NAME) or (
            os.path.join(prefix, "include") if prefix else None
        )
        self.lib_dir = os.getenv(LLVM_LIB_DIR_NAME) or (
            os.path.join(prefix, "lib") if prefix else None
        )
        if not self.include_dir or not self.lib_dir:
            print(
                f"Could not find llvm-config in ${LLVM_PREFIX_NAME} or $PATH and no manual layout was given. "
                f"Set ${LLVM_PREFIX_NAME}, or both ${LLVM_INCLUDE_DIR_NAME} and ${LLVM_LIB_DIR_NAME}."
            )
            exit(1)
        if not os.path.isfile(os.path.join(self.include_dir, "llvm", "Config", "llvm-config.h")):
            print(f"No llvm/Config/llvm-config.h below {self.include_dir}")
            exit(1)

    def get_llvm_libraries(self) -> (list[str], str, list[str]):
        explicit = os.getenv(LLVM_LIBS_NAME)
        if explicit:
            libraries = _split_list(explicit)
        else:
            libraries = []
            for pattern in ("LLVM*.lib", "libLLVM*.a"):
                for path in sorted(glob(os.path.join(self.lib_dir, pattern))):
                    base = os.path.basename(path)
                    name = base[: base.rindex(".")]
                    if name.startswith("lib"):
                        name = name[3:]
                    # LLVM-C.lib is the import library of LLVM-C.dll, not a static library
                    if name in ("LLVM-C", "LLVM"):
                        continue
                    libraries.append(name)
            if not libraries:
                print(f"No static LLVM libraries (LLVM*.lib or libLLVM*.a) in {self.lib_dir}")
                exit(1)

        system = os.getenv(LLVM_SYSTEM_LIBS_NAME)
        if system is not None:
            libraries += _split_list(system)
        elif sys.platform == "win32":
            libraries += ["psapi", "shell32", "ole32", "uuid", "advapi32", "ws2_32", "ntdll", "version"]
        elif sys.platform.startswith("linux"):
            # The libraries of a manual layout are static and come from build-llvm.sh, which links no zlib, zstd or
            # terminfo. LLVM's Support library still needs the thread, dynamic loading, math and clock functions.
            libraries += ["pthread", "dl", "m", "rt"]

        libraries, extra_objects = resolve_archives(libraries, self.lib_dir, [])
        return libraries, self.lib_dir, extra_objects

    def get_llvm_include_dir(self) -> str:
        return self.include_dir


def find_llvm():
    prefix = os.getenv(LLVM_PREFIX_NAME)
    config = os.path.join(prefix, "bin/llvm-config") if prefix else "llvm-config"
    has_config = (os.path.isfile(config) or os.path.isfile(config + ".exe")) if prefix else _which("llvm-config")
    if has_config:
        return ValidLLVMConfig()
    return ManualLLVMConfig()


def _which(name: str) -> bool:
    from shutil import which

    return which(name) is not None


def static_system_libs(libraries: list[str], extra_objects: list[str]):
    """Replaces -lzstd / -lz by their static archives where one is found in a lib directory."""
    if os.getenv(STATIC_SYSTEM_LIBS_NAME) != "1" or sys.platform == "win32":
        return libraries, extra_objects

    search = [d for d in os.getenv("NYXSTONE_STATIC_LIB_DIRS", "").split(os.pathsep) if d]
    search += ["/opt/homebrew/lib", "/usr/local/lib", "/usr/lib64", "/usr/lib", "/lib"]
    kept = []
    for lib in libraries:
        if lib in ("zstd", "z"):
            for directory in search:
                archive = os.path.join(directory, f"lib{lib}.a")
                if os.path.isfile(archive):
                    extra_objects.append(archive)
                    break
            else:
                kept.append(lib)
        else:
            kept.append(lib)
    return kept, extra_objects


needs_llvm = not (METADATA_ONLY_COMMANDS & set(sys.argv[1:]))

if needs_llvm:
    llvm = find_llvm()
    llvm_libs, llvm_lib_dir, llvm_extra_objects = llvm.get_llvm_libraries()
    llvm_libs, llvm_extra_objects = static_system_libs(llvm_libs, llvm_extra_objects)
    llvm_inc_dir = llvm.get_llvm_include_dir()
else:
    llvm_libs, llvm_lib_dir, llvm_extra_objects, llvm_inc_dir = [], "", [], ""

nyxstone_srcs = glob("nyxstone-cpp/src/*.cpp")

binder = ["nyxstone-cpp/pynyxstone.cpp"]

# nanobind's own runtime is compiled into the module (the static variant of nanobind_add_module).
NANOBIND_LIB = os.path.join(nanobind.source_dir(), "nb_combined.cpp")
NANOBIND_INCLUDES = [
    nanobind.include_dir(),
    os.path.join(os.path.dirname(nanobind.include_dir()), "ext", "robin_map", "include"),
]

srcs = sorted(nyxstone_srcs + binder) + [NANOBIND_LIB]

# nanobind can target the stable ABI from CPython 3.12 on (not on free-threaded builds). Such a module is
# tagged abi3 and loads on every later CPython. Older interpreters get a version-specific module.
STABLE_ABI_MIN = (3, 12)
USE_STABLE_ABI = sys.version_info >= STABLE_ABI_MIN and not sysconfig.get_config_var("Py_GIL_DISABLED")
STABLE_ABI_HEX = "0x030C0000"

extra_link_args = []
extra_compile_args = []
if sys.platform == "win32":
    extra_compile_args += ["/std:c++17", "/EHsc", "/bigobj", "/Zc:__cplusplus"]
else:
    extra_compile_args += ["-std=c++17", "-fvisibility=hidden"]
if sys.platform == "darwin":
    # drop LLVM code that the module never references
    # and export only the module entry point, so that dead_strip can drop what the LLVM archives
    # export but nothing uses (-x also removes local symbol names)
    extra_link_args += ["-Wl,-dead_strip", "-Wl,-exported_symbol,_PyInit_nyxstone_cpp", "-Wl,-x"]
    # Some Python builds (Homebrew, uv) put -mmacosx-version-min=11.0 into their compiler flags, which
    # silently overrides MACOSX_DEPLOYMENT_TARGET. Repeat the variable as a flag so the minimum
    # version of the module matches the wheel tag and the version the LLVM archives were built for.
    target = os.getenv("MACOSX_DEPLOYMENT_TARGET")
    if target:
        extra_compile_args += [f"-mmacosx-version-min={target}"]
        extra_link_args += [f"-mmacosx-version-min={target}"]
elif sys.platform.startswith("linux"):
    # keep the vendored LLVM symbols private and drop unreferenced sections
    extra_link_args += ["-Wl,--gc-sections", "-Wl,--exclude-libs,ALL", "-Wl,-s"]
    extra_compile_args += ["-ffunction-sections", "-fdata-sections"]
    if os.getenv(STATIC_LIBCXX_NAME) == "1":
        extra_link_args += ["-static-libstdc++", "-static-libgcc"]

if sys.platform.startswith("linux"):
    # llvm-config lists -ltinfo and -lxml2, but the MC layer only needs them in code that gc-sections
    # removes. Without --as-needed they stay in DT_NEEDED and auditwheel has to bundle them
    # (libxml2 and liblzma add about 2 MB). The flag is passed as an "object" because those are placed
    # before the -l options on the link line; extra_link_args come after them. The archives go in a group
    # because GNU ld reads each archive once, in order: llvm-config lists them in dependency order, but the archives
    # of a manual layout (build-llvm.sh) are in alphabetical order, so MC's objects that a target library needs
    # would be left out.
    llvm_extra_objects = ["-Wl,--start-group"] + llvm_extra_objects + ["-Wl,--end-group", "-Wl,--as-needed"]

# The official LLVM release archives and most LLVM builds are compiled without RTTI. Nyxstone derives
# from LLVM classes (MCELFStreamer, MCObjectFileInfo), so its sources must be compiled without RTTI too:
# otherwise the module has undefined typeinfo symbols and fails to import ("undefined symbol:
# _ZTIN4llvm13MCELFStreamerE"). nanobind and the binding file need RTTI, so only the nyxstone sources get
# the flag.
NO_RTTI_FLAG = "/GR-" if sys.platform == "win32" else "-fno-rtti"

# Flags for nanobind's own runtime (nb_combined.cpp), the same ones its CMake build uses: it does type
# punning on Python objects, so strict aliasing is off, and release builds drop the long assertion messages.
if sys.platform == "win32":
    NANOBIND_LIB_FLAGS = ["/DNB_BUILD", "/DNB_COMPACT_ASSERTIONS", "/D_CRT_SECURE_NO_WARNINGS"]
else:
    NANOBIND_LIB_FLAGS = ["-DNB_BUILD", "-DNB_COMPACT_ASSERTIONS", "-fno-strict-aliasing"]


class build_ext(_build_ext):
    """Compiles three groups of sources with different flags: nyxstone (no RTTI), nanobind's runtime
    and the binding file."""

    def build_extension(self, ext):
        compiler = self.compiler
        compile_all = compiler.compile
        core = {os.path.normpath(src) for src in nyxstone_srcs}
        nb_lib = os.path.normpath(NANOBIND_LIB)

        def group_flags(src):
            path = os.path.normpath(src)
            if path in core:
                return (NO_RTTI_FLAG,)
            if path == nb_lib:
                return tuple(NANOBIND_LIB_FLAGS)
            return ()

        def compile_split(sources, output_dir=None, macros=None, include_dirs=None, debug=0,
                          extra_preargs=None, extra_postargs=None, depends=None):
            objects = {}
            flag_sets = []
            for src in sources:
                if group_flags(src) not in flag_sets:
                    flag_sets.append(group_flags(src))
            for flags in flag_sets:
                group = [src for src in sources if group_flags(src) == flags]
                postargs = list(extra_postargs or []) + list(flags)
                built = compile_all(group, output_dir, macros, include_dirs, debug,
                                    extra_preargs, postargs, depends)
                objects.update(zip(group, built))
            return [objects[src] for src in sources]

        compiler.compile = compile_split
        try:
            super().build_extension(ext)
        finally:
            compiler.compile = compile_all


ext_modules = [
    Extension(
        name="nyxstone_cpp",
        sources=srcs,
        include_dirs=["nyxstone-cpp/include/", "nyxstone-cpp/vendor", "nyxstone-cpp/src/"]
        + NANOBIND_INCLUDES
        + ([llvm_inc_dir] if llvm_inc_dir else []),
        define_macros=[("Py_LIMITED_API", STABLE_ABI_HEX)] if USE_STABLE_ABI else [],
        py_limited_api=USE_STABLE_ABI,
        language="c++",
        libraries=llvm_libs,
        # only needed when a library could not be resolved to an archive (shared LLVM)
        library_dirs=[llvm_lib_dir] if llvm_lib_dir and any(l.startswith("LLVM") for l in llvm_libs) else [],
        extra_objects=llvm_extra_objects,
        extra_compile_args=extra_compile_args,
        extra_link_args=extra_link_args,
    )
]

# The name, version and metadata are in pyproject.toml. The wheel is tagged abi3 for CPython 3.12 and later.
setup(
    ext_modules=ext_modules,
    cmdclass={"build_ext": build_ext},
    options={"bdist_wheel": {"py_limited_api": "cp312"}} if USE_STABLE_ABI else {},
)
