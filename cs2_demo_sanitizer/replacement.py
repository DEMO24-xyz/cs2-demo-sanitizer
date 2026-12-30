"""Load the bundled fixed-size Opus packets used for voice replacement."""

from hashlib import sha256
from pathlib import Path

_ASSET = Path(__file__).parent / "assets" / "default_replacement_sound.opus"
_SHA256 = "66336eba8a24ecc01ad527188948dd2dea3ff8927dc47ab5509b5dfd56a2d325"


def load_packets() -> bytes:
    """Extract audio packets from the verified bundled Ogg Opus file."""
    try:
        data = _ASSET.read_bytes()
    except OSError as error:
        raise RuntimeError("Unable to read replacement sound") from error
    if sha256(data).hexdigest() != _SHA256:
        raise RuntimeError("Replacement sound integrity check failed")

    packets = []
    pending = bytearray()
    pos = 0
    while pos < len(data):
        if len(data) - pos < 27 or data[pos : pos + 5] != b"OggS\x00":
            raise RuntimeError("Invalid replacement sound Ogg page")
        flags = data[pos + 5]
        count = data[pos + 26]
        lace_start = pos + 27
        body = lace_start + count
        if body > len(data) or bool(flags & 1) != bool(pending):
            raise RuntimeError("Invalid replacement sound Ogg lacing")
        laces = data[lace_start:body]
        if body + sum(laces) > len(data):
            raise RuntimeError("Truncated replacement sound Ogg page")
        for length in laces:
            pending.extend(data[body : body + length])
            body += length
            if length < 255:
                packets.append(bytes(pending))
                pending.clear()
        pos = body
    if pending or len(packets) < 3:
        raise RuntimeError("Incomplete replacement sound")
    head, tags, *audio = packets
    if len(head) < 19 or head[:8] != b"OpusHead" or head[9] != 1 or head[18] != 0:
        raise RuntimeError("Replacement sound must be mono Opus")
    if not tags.startswith(b"OpusTags"):
        raise RuntimeError("Missing replacement sound Opus tags")
    if not audio or any(len(packet) != 40 or packet[0] != 0xF0 for packet in audio):
        raise RuntimeError("Unsupported replacement sound Opus packets")
    return b"".join(audio)
