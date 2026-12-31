# Runtime architecture

The first 16 bytes of a CS2 demo include two offsets that point near the end of the recording. The CLI can correct those offsets before publishing a file. Magic Eraser sends the header while the rest of the demo is still arriving, so every frame it sends must keep its original size.

```mermaid
flowchart TD
    L["CLI · local file"] --> P["Calculate offsets, then write"]
    U["CLI · signed URL"] --> H["Write once, then patch offsets"]
    P --> T["Verify temporary archive"]
    H --> T
    T --> F["Publish .dem.zst"]
    A["API · signed URL"] --> W["Start native worker"]
    W --> S["Rewrite frames at their stored size"]
    S --> D["Stream .dem.zst or .dem"]
```

## Why a silent packet can change the file size

A `.dem.zst` file wraps the demo in **Zstandard** compression. Inside the demo, individual frames can use **Snappy** compression. Voice messages inside those frames carry **Opus** audio.

The sanitizer pads a silent Opus packet to the original packet length and overwrites supported player chat text with zero bytes. Those edits preserve message boundaries. The new bytes can still compress differently.

For example, if a rewritten Snappy payload shrinks by eight bytes and its length field stays the same width, every later frame starts eight bytes earlier. The trailer and file-info offsets in the demo header must move too. Changes to the outer Zstandard size have no effect on those offsets.

## CLI · verify before publishing

The [archive processor](../cs2_demo_sanitizer/demo.py) chooses a strategy based on whether it can reread the source.

- **Local file.** The first pass calculates the new offsets. The second writes the corrected archive and checks that the input stayed the same. An already clean archive is copied byte for byte.
- **Signed URL.** The [single-pass writer](../cs2_demo_sanitizer/one_pass.py) fetches the source once, reserves space for the header in a temporary archive, then fills in the offsets. It rereads the temporary archive twice, first to compute the checksum and again for verification.

During verification, both paths check the offsets, decoded length and frame digest and confirm that no further edits are needed. The CLI publishes the verified file with a hard link to avoid overwriting a destination created during processing. A dry run stops after scanning the input.

## Magic Eraser · verify while streaming

[FastAPI](../cs2_demo_sanitizer/api.py) accepts up to 8 active downloads per server process by default, configurable at startup with the positive integer `MAX_CONCURRENT_DOWNLOADS`. Requests over capacity receive HTTP 503 and are not queued. A [worker subprocess](../cs2_demo_sanitizer/api_worker.py) reads the signed URL and sends output through a bounded buffer. The browser requests Zstandard output. API clients can also request an uncompressed demo.

The [native stream](../cs2_demo_sanitizer/_stream_native.pyx) checks each rewritten [Snappy block](../cs2_demo_sanitizer/_snappy_native.pyx). When only literal bytes change, it checks that every unchanged copy still produces the intended bytes. It decodes repaired or recompressed blocks again. `DEBUG_VERIFY_SNAPPY=1` forces that second decode for every rewritten block.

For [replacement audio](../cs2_demo_sanitizer/_replacement_stream_native.pyx), individual supported Opus packets shorter than 40 bytes are silenced. If replacement fails to fit the exact Snappy size, the worker retries the entire frame with silence and preserves any SteamID edits. If a required edit still cannot fit, the transfer stops. **Discard partial downloads.** The server cannot retract bytes already sent.

With [SteamID randomization](../cs2_demo_sanitizer/identity_stream.py) enabled, the worker reads ahead after the file header to find the signon commands, then replays the buffered frames. The transfer stops if this lookahead exceeds 4,096 frames or 16 MiB.

SteamID mappings, decoder state and caches belong to one recording. A [disconnect](../cs2_demo_sanitizer/api_lifecycle.py) cancels the job and the server reaps the worker. Names and identifiers in free text can remain. See [API and deployment](../README.md#api-and-deployment) for signed URL handling and [native setup](../README.md#run-the-api-without-docker) for build instructions.

## Independent verification

The [standalone verifier](../verify_sanitized.py) walks the original and sanitized archives together. It decodes voice per speaker to check silence and duration, checks that player chat bytes are zeroed and compares surrounding fields. It supports default sanitization only. See [Check a result](../README.md#check-a-result) for usage.
