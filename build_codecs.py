"""Build the pinned static codec libraries used by the browser engine."""

from __future__ import annotations

import hashlib
import inspect
import os
from pathlib import Path
import platform
import subprocess
import tarfile
import urllib.request

ROOT = Path(__file__).resolve().parent
SOURCES = ROOT / "build" / "codec-src"
PREFIX = ROOT / "build" / "codecs"
CODECS = (
    (
        "v1.5.7",
        "zstd-1.5.7",
        "https://codeload.github.com/facebook/zstd/tar.gz/refs/tags/v1.5.7",
        "37d7284556b20954e56e1ca85b80226768902e2edabd3b649e9e72c0c9012ee3",
    ),
    (
        "1.2.2",
        "snappy-1.2.2",
        "https://codeload.github.com/google/snappy/tar.gz/refs/tags/1.2.2",
        "90f74bc1fbf78a6c56b3c4a082a05103b3a56bb17bca1a27e052ea11723292dc",
    ),
)


def _source(tag, directory, url, digest):
    SOURCES.mkdir(parents=True, exist_ok=True)
    archive = SOURCES / f"{tag}.tar.gz"
    if not archive.exists():
        temporary = archive.with_suffix(".download")
        try:
            with urllib.request.urlopen(url) as response, temporary.open("wb") as output:
                while chunk := response.read(1024 * 1024):
                    output.write(chunk)
            temporary.replace(archive)
        finally:
            temporary.unlink(missing_ok=True)
    with archive.open("rb") as stream:
        checksum = hashlib.sha256()
        while chunk := stream.read(1024 * 1024):
            checksum.update(chunk)
        actual = checksum.hexdigest()
    if actual != digest:
        raise RuntimeError(f"Checksum mismatch for {archive}")
    source = SOURCES / directory
    if not source.exists():
        with tarfile.open(archive, "r:gz") as tar:
            if "filter" in inspect.signature(tar.extractall).parameters:
                tar.extractall(SOURCES, filter="data")
            elif (tag, directory, url, digest) in CODECS:
                # This archive has just passed the pinned SHA-256 check above.
                tar.extractall(SOURCES)
            else:
                raise RuntimeError("Unfiltered extraction requires a pinned archive")
    return source


def ensure_codecs():
    """Build missing libraries from checksum-verified source archives."""
    try:
        import cmake
    except ImportError:
        cmake_executable = "cmake"
    else:
        cmake_executable = str(Path(cmake.CMAKE_BIN_DIR) / "cmake")
    for codec, lib, header in (
        (CODECS[0], "libzstd.a", "zstd.h"),
        (CODECS[1], "libsnappy.a", "snappy-c.h"),
    ):
        if (PREFIX / "lib" / lib).is_file() and (PREFIX / "include" / header).is_file():
            continue
        source = _source(*codec)
        is_zstd = codec is CODECS[0]
        build = ROOT / "build" / ("zstd-cmake" if is_zstd else "snappy-cmake")
        cmake_source = source / "build" / "cmake" if is_zstd else source
        options = [
            "-DCMAKE_BUILD_TYPE=Release",
            "-DCMAKE_POSITION_INDEPENDENT_CODE=ON",
            f"-DCMAKE_INSTALL_PREFIX={PREFIX}",
            "-DCMAKE_INSTALL_LIBDIR=lib",
            "-DBUILD_SHARED_LIBS=OFF",
        ]
        if is_zstd:
            options += [
                "-DZSTD_BUILD_STATIC=ON",
                "-DZSTD_BUILD_SHARED=OFF",
                "-DZSTD_BUILD_PROGRAMS=OFF",
                "-DZSTD_BUILD_TESTS=OFF",
                "-DZSTD_MULTITHREAD_SUPPORT=OFF",
            ]
        else:
            options += ["-DSNAPPY_BUILD_TESTS=OFF", "-DSNAPPY_BUILD_BENCHMARKS=OFF"]
        if platform.system() == "Darwin" and not os.environ.get("ARCHFLAGS"):
            options.append(f"-DCMAKE_OSX_ARCHITECTURES={platform.machine()}")
        subprocess.run(
            [cmake_executable, "-S", str(cmake_source), "-B", str(build), *options], check=True
        )
        subprocess.run(
            [cmake_executable, "--build", str(build), "--config", "Release", "--target", "install"],
            check=True,
        )
