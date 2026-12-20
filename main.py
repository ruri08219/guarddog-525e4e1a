"""Emit the guard-dog entry image to the harness output slot.

The competition gate accepts one whole image at /output/entry.png,
at most 1 MiB and exactly 1024x1024.  This program copies the
bundled entry.jpg into that slot, but only after proving the bytes
are the pinned picture: correct size, JPEG framing, dimensions and
digest.  The landed file is then read back and checked again so a
truncated or swapped write can never slip through silently.
"""

import hashlib
import sys
from pathlib import Path

# Pinned identity of the finished artwork.  Any drift means the
# wrong picture would be judged, so the run must stop instead.
EXPECTED_DIGEST = "596442af79a0415b4faeef0d1a53648cec1dddabd4766f259361c6c8bd56f943"
EXPECTED_WIDTH = 1024
EXPECTED_HEIGHT = 1024
SIZE_CAP_BYTES = 1_048_576

JPEG_SOI = b"\xff\xd8"
JPEG_EOI = b"\xff\xd9"
SOF_MARKERS = frozenset((0xC0, 0xC2))  # baseline and progressive frames
SOS_MARKER = 0xDA  # scan data starts here; no frame header beyond it
STANDALONE_MARKERS = frozenset((0x01, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8))


def frame_dimensions(blob, label):
    """Walk JPEG segments until the start-of-frame header.

    Returns (width, height) read big-endian from the SOF0 or SOF2
    segment.  Raises AssertionError with a labelled message when
    the segment chain is malformed or no frame header is present.
    """
    offset = len(JPEG_SOI)
    total = len(blob)
    while offset + 4 <= total:
        assert blob[offset] == 0xFF, f"{label}: segment at {offset} lacks 0xFF prefix"
        marker = blob[offset + 1]
        # Skip 0xFF fill bytes that may pad the marker position.
        while marker == 0xFF and offset + 2 < total:
            offset += 1
            marker = blob[offset + 1]
        if marker in STANDALONE_MARKERS:
            offset += 2
            continue
        segment_length = int.from_bytes(blob[offset + 2:offset + 4], "big")
        assert segment_length >= 2, f"{label}: segment 0x{marker:02X} has bad length {segment_length}"
        assert offset + 2 + segment_length <= total, f"{label}: segment 0x{marker:02X} overruns the file"
        if marker in SOF_MARKERS:
            assert segment_length >= 7, f"{label}: frame header too short ({segment_length} bytes)"
            height = int.from_bytes(blob[offset + 5:offset + 7], "big")
            width = int.from_bytes(blob[offset + 7:offset + 9], "big")
            return width, height
        assert marker != SOS_MARKER, f"{label}: scan data reached before any frame header"
        offset += 2 + segment_length
    raise AssertionError(f"{label}: no SOF0/SOF2 frame header found in {total} bytes")


def inspect_payload(blob, label):
    """Validate one copy of the image bytes end to end.

    Checks the size cap, JPEG start/end markers, frame dimensions
    and the pinned SHA-256 digest.  Returns a facts tuple of
    (byte_count, digest, width, height) for the caller to compare.
    """
    byte_count = len(blob)
    assert byte_count > 0, f"{label}: image is empty"
    assert byte_count <= SIZE_CAP_BYTES, (
        f"{label}: {byte_count} bytes exceeds the {SIZE_CAP_BYTES}-byte cap"
    )
    assert blob[:2] == JPEG_SOI, f"{label}: missing JPEG SOI marker FF D8"
    assert blob[-2:] == JPEG_EOI, f"{label}: missing JPEG EOI marker FF D9"
    width, height = frame_dimensions(blob, label)
    assert (width, height) == (EXPECTED_WIDTH, EXPECTED_HEIGHT), (
        f"{label}: dimensions {width}x{height}, expected "
        f"{EXPECTED_WIDTH}x{EXPECTED_HEIGHT}"
    )
    digest = hashlib.sha256(blob).hexdigest()
    assert digest == EXPECTED_DIGEST, (
        f"{label}: sha256 {digest} does not match pinned {EXPECTED_DIGEST}"
    )
    return byte_count, digest, width, height


def main():
    here = Path(__file__).resolve().parent
    source_path = here / "entry.jpg"
    assert source_path.is_file(), f"source image not found beside main.py: {source_path}"
    source_blob = source_path.read_bytes()
    src_count, src_digest, src_w, src_h = inspect_payload(source_blob, "entry.jpg")

    output_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/output")
    output_dir.mkdir(parents=True, exist_ok=True)
    landed_path = output_dir / "entry.png"
    staging_path = output_dir / "entry.png.part"

    # Stage beside the target, then swap in one replace so the
    # gate only ever sees either nothing or the complete picture.
    try:
        staging_path.write_bytes(source_blob)
        staging_path.replace(landed_path)
    except BaseException:
        staging_path.unlink(missing_ok=True)
        raise

    landed_blob = landed_path.read_bytes()
    out_count, out_digest, out_w, out_h = inspect_payload(landed_blob, "entry.png")
    assert out_count == src_count, f"landed size {out_count} != source size {src_count}"
    assert out_digest == src_digest, "landed digest differs from source digest"
    assert (out_w, out_h) == (src_w, src_h), "landed dimensions differ from source"
    # Byte-for-byte cross-check: digest equality already implies
    # this, but comparing the buffers directly catches any future
    # edit that weakens the digest check above.
    assert landed_blob == source_blob, "landed bytes differ from source bytes"
    assert not staging_path.exists(), f"staging file left behind: {staging_path}"

    cap_kib = SIZE_CAP_BYTES // 1024
    used_kib = out_count / 1024
    headroom_bytes = SIZE_CAP_BYTES - out_count
    headroom_kib = headroom_bytes / 1024
    used_pct = 100.0 * out_count / SIZE_CAP_BYTES
    print(
        f"entry.png ready: {landed_path} | {out_count} bytes "
        f"({used_kib:.1f} KiB of {cap_kib} KiB cap, "
        f"{used_pct:.1f}% used, {headroom_kib:.1f} KiB headroom) | "
        f"{out_w}x{out_h} | sha256 {out_digest}"
    )


if __name__ == "__main__":
    main()
