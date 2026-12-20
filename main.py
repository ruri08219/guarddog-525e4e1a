"""Ramp Raid: The Living Ladder — deliver the contest picture.

A hopeless guard dog stretches itself into a living ramp to the
kitchen counter and holds the cookie jar open while a tiny raccoon
rides up its back with the loot. This program checks that the
shipped JPEG is exactly the pinned 1024x1024 entry, then copies it
byte for byte to entry.png in the output folder. Standard library
only, so the grading sandbox needs nothing beyond Python itself.
"""

import hashlib
import sys
from pathlib import Path

EXPECTED_SHA256 = "596442af79a0415b4faeef0d1a53648cec1dddabd4766f259361c6c8bd56f943"
MAX_BYTES = 1_048_576
EDGE = 1024
JPEG_START = b"\xff\xd8"
JPEG_END = b"\xff\xd9"


def jpeg_dimensions(blob: bytes) -> tuple[int, int]:
    """Read width and height from the JPEG start-of-frame segment.

    Segments after the opening marker each carry a two-byte length,
    except standalone markers which stand alone. Encoders may also
    pad with extra 0xFF fill bytes before a marker, so those are
    skipped before the marker byte itself is read. Walking the
    segments leads to a start-of-frame header (SOF0 or SOF2)
    holding height then width as big-endian pairs.
    """
    assert blob[:2] == JPEG_START, "blob does not begin with JPEG start bytes"
    pos = 2
    while pos + 4 <= len(blob):
        assert blob[pos] == 0xFF, f"expected a segment marker at byte {pos}"
        # Skip any run of 0xFF fill bytes; the marker is the first
        # byte that is neither 0xFF padding nor the 0x00 stuffed zero.
        marker_pos = pos + 1
        while marker_pos < len(blob) and blob[marker_pos] == 0xFF:
            marker_pos += 1
        assert marker_pos < len(blob), "blob ends inside a run of fill bytes"
        marker = blob[marker_pos]
        assert marker != 0x00, f"stuffed zero byte outside scan data at byte {marker_pos}"
        if marker in (0xC0, 0xC2):
            pos = marker_pos - 1
            assert pos + 9 <= len(blob), "start-of-frame header is truncated"
            height = int.from_bytes(blob[pos + 5 : pos + 7], "big")
            width = int.from_bytes(blob[pos + 7 : pos + 9], "big")
            assert width > 0 and height > 0, "frame header reports zero size"
            return width, height
        segment_start = marker_pos - 1
        if marker == 0x01 or 0xD0 <= marker <= 0xD9:
            pos = segment_start + 2
            continue
        length = int.from_bytes(blob[segment_start + 2 : segment_start + 4], "big")
        assert length >= 2, f"segment at byte {segment_start} declares length {length}"
        pos = segment_start + 2 + length
    raise AssertionError("no start-of-frame segment found in the blob")


def validate(blob: bytes) -> tuple[int, int, str]:
    """Check size cap, JPEG magic, dimensions and pinned digest."""
    assert 0 < len(blob) <= MAX_BYTES, f"blob is {len(blob)} bytes, cap is {MAX_BYTES}"
    assert blob[:2] == JPEG_START, "opening bytes are not JPEG magic"
    assert blob[-2:] == JPEG_END, "closing bytes are not JPEG magic, file may be truncated"
    width, height = jpeg_dimensions(blob)
    assert (width, height) == (EDGE, EDGE), f"picture is {width}x{height}, contest wants {EDGE}x{EDGE}"
    digest = hashlib.sha256(blob).hexdigest()
    assert digest == EXPECTED_SHA256, f"digest {digest} does not match the pinned entry"
    return width, height, digest


def main() -> None:
    here = Path(__file__).resolve().parent
    source = here / "entry.jpg"
    assert source.is_file(), f"entry.jpg should sit beside main.py, looked in {here}"
    blob = source.read_bytes()
    width, height, digest = validate(blob)

    out_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/output")
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / "entry.png"
    staging = out_dir / "entry.png.part"
    try:
        staging.write_bytes(blob)
        staging.replace(target)
    except BaseException:
        # Never leave a half-written staging file behind: the gate
        # should only ever see the finished entry.png or nothing.
        staging.unlink(missing_ok=True)
        raise

    landed = target.read_bytes()
    assert len(landed) == len(blob), "landed file changed size during the copy"
    landed_width, landed_height, landed_digest = validate(landed)
    assert landed_digest == digest, "landed digest drifted from the source digest"
    assert (landed_width, landed_height) == (width, height), "landed frame size drifted"
    headroom = MAX_BYTES - len(landed)
    print(
        f"entry.png ready: {target} | {len(landed)} bytes "
        f"({len(landed) / 1024:.1f} KiB of {MAX_BYTES // 1024} KiB, "
        f"{headroom} bytes under the cap) "
        f"| {width}x{height} | sha256 {digest}"
    )


if __name__ == "__main__":
    main()
