FROM python:3.12-bookworm AS native
WORKDIR /build
COPY requirements-build.txt ./
RUN python -m pip install --no-cache-dir -r requirements-build.txt
COPY build_native.py build_codecs.py ./
RUN python -c "from build_codecs import ensure_codecs; ensure_codecs()"
COPY cs2_demo_sanitizer/identity*.py cs2_demo_sanitizer/*.pyx cs2_demo_sanitizer/*.pxd ./cs2_demo_sanitizer/
RUN python build_native.py build_ext --inplace

FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt requirements-api.txt ./
RUN apt-get update && apt-get install -y --no-install-recommends libstdc++6 \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir -r requirements-api.txt \
    && groupadd --system app \
    && useradd --system --gid app --home-dir /app --no-create-home app

COPY cs2_demo_sanitizer/*.py cs2_demo_sanitizer/*.pyx cs2_demo_sanitizer/*.pxd ./cs2_demo_sanitizer/
COPY cs2_demo_sanitizer/web/ ./cs2_demo_sanitizer/web/
COPY cs2_demo_sanitizer/assets/default_replacement_sound.opus ./cs2_demo_sanitizer/assets/
COPY cs2-demo-sanitizer.py Dockerfile build_native.py build_codecs.py LICENSE ./
COPY --from=native /build/cs2_demo_sanitizer/*.so ./cs2_demo_sanitizer/
RUN python -c "from cs2_demo_sanitizer import _packet_native, _voice_native, _snappy_native, _archive_native, _stream_native, _replacement_native, _replacement_packet_native, _replacement_stream_native; from cs2_demo_sanitizer.identity_stream import IdentityStream; from cs2_demo_sanitizer.replacement import load_packets; load_packets()"

USER app
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/', timeout=3).close()"]

CMD ["python", "-m", "uvicorn", "cs2_demo_sanitizer.api:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--no-access-log"]
