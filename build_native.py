"""Build native packet and streaming extensions in place."""

import os
import platform

from setuptools import Extension, setup
from Cython.Build import cythonize

from build_codecs import PREFIX, ensure_codecs

if platform.system() == "Darwin" and not os.environ.get("ARCHFLAGS"):
    os.environ["ARCHFLAGS"] = f"-arch {platform.machine()}"

ensure_codecs()
include_dirs = [str(PREFIX / "include")]
runtime = ["-lc++"] if platform.system() == "Darwin" else ["-lstdc++"]
extensions = []
for name in (
    "_identity_native",
    "_identity_tables_native",
    "_identity_proto_native",
    "_packet_native",
    "_voice_native",
    "_snappy_native",
    "_archive_native",
    "_stream_native",
    "_replacement_native",
    "_replacement_packet_native",
    "_replacement_stream_native",
):
    kwargs = {}
    if name in ("_archive_native", "_snappy_native"):
        lib = "libzstd.a" if name == "_archive_native" else "libsnappy.a"
        kwargs = {"include_dirs": include_dirs, "extra_objects": [str(PREFIX / "lib" / lib)]}
        if name == "_snappy_native":
            kwargs["extra_link_args"] = runtime
    extensions.append(
        Extension(f"cs2_demo_sanitizer.{name}", [f"cs2_demo_sanitizer/{name}.pyx"], **kwargs)
    )

for name in (
    "identity",
    "identity_stream",
    "identity_tables",
    "identity_entities",
    "identity_paths",
    "identity_values",
):
    extensions.append(Extension(f"cs2_demo_sanitizer.{name}", [f"cs2_demo_sanitizer/{name}.py"]))

setup(
    name="cs2-demo-sanitizer-native",
    version="1.0",
    packages=["cs2_demo_sanitizer"],
    package_data={"cs2_demo_sanitizer": ["assets/default_replacement_sound.opus"]},
    ext_modules=cythonize(
        extensions,
        language_level=3,
        compiler_directives={"annotation_typing": False},
        build_dir="build/cython",
    ),
)
