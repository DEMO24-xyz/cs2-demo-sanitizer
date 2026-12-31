# CS2 Demo Sanitizer (Player Anonymizer)

> [!NOTE]
> **AI disclosure**
>
> AI coding agents contributed to the design, implementation, testing, code review, and documentation of this project under the maintainer’s direction.

Using it in production requires integration tailored to your platform and use case, including how you retrieve recordings, control access and deliver sanitized copies.

- **CLI** accepts local files and presigned HTTPS URLs.
- **Magic Eraser** is a web app that accepts presigned HTTPS URLs. It can also replace speech with a sound and randomize SteamIDs.

**Players may still be identifiable.** Names, speaker metadata, timing and other text can remain. SteamID replacement skips arbitrary text and unknown message formats. Random IDs may belong to real accounts.

## CLI quick start

Run these commands from the project folder on macOS or Linux. Python 3.12 is recommended.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python cs2-demo-sanitizer.py match.dem.zst --dry-run
.venv/bin/python cs2-demo-sanitizer.py match.dem.zst -o match.clean.dem.zst
```

`--dry-run` checks the demo without writing a file. With `-o`, the CLI verifies the cleaned copy before saving it. Use a new output path on a filesystem that supports hard links. Allow about one demo’s worth of free space.

### Read from a signed URL

Use a presigned HTTPS GET URL that requires no extra headers, credentials or redirects. If the URL is in `DEMO_URL`, pass it through standard input to keep it out of the command arguments.

```sh
printf '%s\n' "$DEMO_URL" | .venv/bin/python cs2-demo-sanitizer.py --url-stdin -o match.clean.dem.zst
```

**Keep signed URLs out of shell history.** Even a dry run downloads the entire demo.

## Browser quick start with Docker

![Magic Eraser browser interface showing the signed URL field, Download button, and optional controls](docs/magic-eraser.png)

Run Docker from the repository root.

```sh
docker build -t cs2-demo-sanitizer .
docker run --rm -p 127.0.0.1:8000:8000 cs2-demo-sanitizer
```

Open [Magic Eraser](http://127.0.0.1:8000/) and paste the signed URL. Keep the default silence or select **Replace** for the bundled sound. Either way, you can select **no id** to randomize SteamIDs for this download.

**Discard interrupted downloads.** Some browsers save incomplete files without warning. If a changed frame cannot fit its original size, try the CLI. It can resize frames but keeps the original SteamIDs.

## API and deployment

Send `GET /download` with these form-encoded query parameters.

| Parameter | Purpose |
| --- | --- |
| `signedUrl` | Required HTTPS URL on port 443. The host must resolve only to public addresses. |
| `format` | `zst` (default) or `dem` for uncompressed output |
| `replace=1` | Replace speech with the bundled sound |
| `noId=1` | Randomize SteamIDs |

Each server process handles up to 8 downloads at once by default. One user can use all 8 slots, or several users can share them. Set `MAX_CONCURRENT_DOWNLOADS` to a positive integer before startup to change the limit. When all slots are in use, the server returns HTTP 503 with `Retry-After: 1` without queuing the request.

Each download has a 4 GiB input limit, a 4 GiB output limit and a 10-minute processing timeout.

**Anyone who can reach the service can submit jobs.** When deploying beyond localhost, protect signed URLs and limit resource use.

- Use HTTPS, rate limiting and one replica. Restrict access to private networks from the server.
- Disable access logs and exclude query strings from logs, traces and error reports.
- Disable proxy buffering and automatic compression. Allow enough time for the first response byte.

## Run the API without Docker

Docker builds the native engine automatically. To build it locally, start with the CLI environment above. You’ll need C and C++ compilers and Python development headers.

```sh
.venv/bin/python -m pip install -r requirements-api.txt -r requirements-build.txt
.venv/bin/python build_native.py build_ext --inplace
.venv/bin/python -m uvicorn cs2_demo_sanitizer.api:app --host 127.0.0.1 --port 8000 --no-access-log
```

Rebuild after changing Python versions, `.pyx` or `.pxd` files, or `cs2_demo_sanitizer/identity*.py`. The CLI works without native extensions.

## Check a result

The sanitizer supports single-packet mono 48 kHz Opus audio. Unsupported layouts stop processing.

For an independent check of silence and cleared chat, install libopus and run the verifier on the original and cleaned files. It does not support **Replace** or **no id** downloads.

```sh
.venv/bin/python verify_sanitized.py match.dem.zst match.clean.dem.zst
```

[Runtime architecture](docs/architecture.md) · [MIT License](LICENSE)
