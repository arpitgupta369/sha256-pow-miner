"""
sha256-pow-miner -- a Bitcoin-style proof-of-work miner (educational).

The pipeline is exactly the one Bitcoin uses:

    1. Build an 80-byte block header:
           version (4) | prev_hash (32) | merkle_root (32) |
           time (4)    | bits (4)       | nonce (4)
       Every integer field is little-endian; the two hash fields are stored in
       "internal" byte order (the byte-reversed form of the value you see in a
       block explorer).
    2. hash = SHA256(SHA256(header))   ("double SHA-256").
    3. Interpret that 32-byte hash as a little-endian 256-bit integer.
    4. The header is a valid block iff  hash_int <= target, where the target is
       decoded from the compact 4-byte "bits" field.
    5. Miners vary the 4-byte nonce (and other fields) until step 4 holds. That
       brute-force search *is* proof of work: on average you must try
       ~ 2**256 / (target + 1) hashes to win.

Randomness note
---------------
The nonce search is a public counter (0, 1, 2, ...), so an ordinary integer
loop is correct and there is nothing secret about it. Whenever real blockchain
code needs *secret* material (wallet keys, nonces for signatures) it must use
``secrets`` / ``os.urandom`` -- never Python's ``random`` module. This file
touches no secret material, so no CSPRNG is required here.

SECURITY / EDUCATIONAL DISCLAIMER
---------------------------------
Reference implementation for learning only. Pure-Python and single-threaded, it
is many orders of magnitude too slow to mine on any real network, and it runs
at toy difficulty so a laptop finds a block in seconds. Not audited. Do not use
it against real funds or a live chain.
"""

from __future__ import annotations

import argparse
import hashlib
import struct
import time as _time
from dataclasses import dataclass, field

# Bitcoin mainnet genesis 'bits' -- this compact value decodes to the maximum
# (easiest) target and defines "difficulty 1".
MAX_TARGET_BITS = 0x1D00FFFF


# --------------------------------------------------------------------------- #
# Hashing primitives
# --------------------------------------------------------------------------- #
def double_sha256(data: bytes) -> bytes:
    """SHA256(SHA256(data)) -- Bitcoin's ubiquitous 'HASH256'."""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def hash_to_int(h: bytes) -> int:
    """Interpret a 32-byte hash the way Bitcoin does: as a little-endian int."""
    return int.from_bytes(h, "little")


def display_hex(h: bytes) -> str:
    """Block-explorer form of a hash: byte-reversed (big-endian) hex."""
    return h[::-1].hex()


# --------------------------------------------------------------------------- #
# Compact "bits" <-> full 256-bit target
# --------------------------------------------------------------------------- #
def compact_to_target(bits: int) -> int:
    """Decode the compact 'nBits' word into the full target integer.

    Layout: the top byte is an exponent (size in bytes); the low 3 bytes are a
    mantissa.  target = mantissa * 256**(exponent - 3).
    """
    size = bits >> 24
    mantissa = bits & 0x007FFFFF
    if size <= 3:
        return mantissa >> (8 * (3 - size))
    return mantissa << (8 * (size - 3))


def target_to_compact(target: int) -> int:
    """Encode a target integer back into the compact 'nBits' word.

    Mirrors Bitcoin's ``CBigNum::GetCompact``. The mantissa is treated as a
    signed value, so if bit 0x00800000 is set we shift right one byte and bump
    the exponent to keep the value positive.
    """
    size = (target.bit_length() + 7) // 8
    if size <= 3:
        compact = target << (8 * (3 - size))
    else:
        compact = target >> (8 * (size - 3))
    if compact & 0x00800000:
        compact >>= 8
        size += 1
    return compact | (size << 24)


def bits_for_zero_bits(zero_bits: int) -> int:
    """Return a compact 'bits' whose target needs ~`zero_bits` leading zeros.

    We build the largest target with `zero_bits` high bits clear, then round it
    through the compact encoding (which only keeps 3 mantissa bytes) -- exactly
    the lossy rounding real Bitcoin difficulty retargeting performs.
    """
    if not 1 <= zero_bits <= 240:
        raise ValueError("zero_bits must be in 1..240")
    target = (1 << (256 - zero_bits)) - 1
    return target_to_compact(target)


def difficulty(bits: int) -> float:
    """bdiff: how many times harder this target is than the genesis maximum."""
    return compact_to_target(MAX_TARGET_BITS) / compact_to_target(bits)


def expected_attempts(bits: int) -> float:
    """Mean number of nonces to try = 2**256 / (target + 1)."""
    return 2 ** 256 / (compact_to_target(bits) + 1)


# --------------------------------------------------------------------------- #
# Merkle root (double-SHA256 binary tree over transaction ids)
# --------------------------------------------------------------------------- #
def merkle_root(txids: list[bytes]) -> bytes:
    """Compute a Bitcoin merkle root from 32-byte txids (internal byte order).

    Adjacent nodes are concatenated and double-SHA256'd; if a level has an odd
    count the last node is duplicated before pairing.
    """
    if not txids:
        # A real block always has at least a coinbase tx; define the edge case.
        return b"\x00" * 32
    layer = list(txids)
    while len(layer) > 1:
        if len(layer) % 2 == 1:
            layer.append(layer[-1])
        layer = [
            double_sha256(layer[i] + layer[i + 1])
            for i in range(0, len(layer), 2)
        ]
    return layer[0]


# --------------------------------------------------------------------------- #
# Block header
# --------------------------------------------------------------------------- #
@dataclass
class BlockHeader:
    """An 80-byte Bitcoin block header."""

    version: int
    prev_hash: bytes  # 32 bytes, internal byte order
    merkle: bytes     # 32 bytes, internal byte order
    timestamp: int
    bits: int
    nonce: int = 0

    def serialize(self) -> bytes:
        if len(self.prev_hash) != 32 or len(self.merkle) != 32:
            raise ValueError("prev_hash and merkle must each be 32 bytes")
        return (
            struct.pack("<I", self.version)
            + self.prev_hash
            + self.merkle
            + struct.pack("<I", self.timestamp)
            + struct.pack("<I", self.bits)
            + struct.pack("<I", self.nonce)
        )

    def hash(self) -> bytes:
        """Double-SHA256 of the serialized header (internal byte order)."""
        return double_sha256(self.serialize())

    def target(self) -> int:
        return compact_to_target(self.bits)

    def is_valid(self) -> bool:
        """True iff this header's proof-of-work meets its own target."""
        return hash_to_int(self.hash()) <= self.target()


# --------------------------------------------------------------------------- #
# Mining
# --------------------------------------------------------------------------- #
@dataclass
class MineResult:
    found: bool
    nonce: int
    hash_bytes: bytes
    attempts: int
    seconds: float
    bits: int = 0
    _fields: dict = field(default_factory=dict)

    @property
    def display_hash(self) -> str:
        return display_hex(self.hash_bytes) if self.hash_bytes else ""

    @property
    def hashrate(self) -> float:
        return self.attempts / self.seconds if self.seconds > 0 else 0.0


def mine(header: BlockHeader, start_nonce: int = 0,
         max_nonce: int = 0xFFFFFFFF) -> MineResult:
    """Search nonces until the double-SHA256 meets the target.

    Only the trailing 4 nonce bytes change per attempt, so we hash a fixed
    76-byte prefix concatenated with the packed nonce -- the same optimization
    real miners make (the "midstate"/prefix trick, minus SHA256 internals).
    """
    target = header.target()
    prefix = (
        struct.pack("<I", header.version)
        + header.prev_hash
        + header.merkle
        + struct.pack("<I", header.timestamp)
        + struct.pack("<I", header.bits)
    )
    t0 = _time.perf_counter()
    attempts = 0
    nonce = start_nonce
    while nonce <= max_nonce:
        attempts += 1
        h = double_sha256(prefix + struct.pack("<I", nonce))
        if int.from_bytes(h, "little") <= target:
            return MineResult(True, nonce, h, attempts,
                              _time.perf_counter() - t0, header.bits)
        nonce += 1
    return MineResult(False, 0, b"", attempts,
                      _time.perf_counter() - t0, header.bits)


# --------------------------------------------------------------------------- #
# Demo
# --------------------------------------------------------------------------- #
def _build_template(bits: int) -> BlockHeader:
    """A fixed, reproducible block template (deterministic mining output)."""
    prev_hash = double_sha256(b"sha256-pow-miner:genesis")
    txids = [
        double_sha256(b"coinbase: 50 BTC to Arpit"),
        double_sha256(b"tx1: alice -> bob"),
        double_sha256(b"tx2: bob -> carol"),
    ]
    return BlockHeader(
        version=0x20000000,
        prev_hash=prev_hash,
        merkle=merkle_root(txids),
        timestamp=1_700_000_000,  # fixed so the found nonce is reproducible
        bits=bits,
        nonce=0,
    )


def run_demo(zero_bits: int = 20) -> int:
    bits = bits_for_zero_bits(zero_bits)
    target = compact_to_target(bits)
    header = _build_template(bits)

    print("=" * 66)
    print("  sha256-pow-miner  --  Bitcoin-style proof of work (educational)")
    print("=" * 66)
    print("Block template")
    print("  version    : 0x%08x" % header.version)
    print("  prev_hash  : %s" % display_hex(header.prev_hash))
    print("  merkleroot : %s" % display_hex(header.merkle))
    print("  timestamp  : %d" % header.timestamp)
    print()
    print("Difficulty")
    print("  requested leading zero bits : %d" % zero_bits)
    print("  bits (compact)              : 0x%08x" % bits)
    print("  target                      : 0x%064x" % target)
    print("  difficulty (vs genesis max) : %.3e" % difficulty(bits))
    print("  expected attempts (mean)    : %.3e" % expected_attempts(bits))
    print()

    print("Mining (varying the 4-byte nonce, this can take a moment)...")
    result = mine(header)
    if not result.found:
        print("  no nonce in range met the target")
        return 1

    print("  FOUND nonce  : %d  (0x%08x)" % (result.nonce, result.nonce))
    print("  attempts     : %d" % result.attempts)
    print("  elapsed      : %.3f s" % result.seconds)
    print("  hashrate     : %.0f hash/s" % result.hashrate)
    print("  block hash   : %s" % result.display_hash)
    print()

    # Verify the winning nonce independently.
    header.nonce = result.nonce
    ok = header.is_valid()
    print("Verification")
    print("  hash_int <= target ? %s" % ("PASS" if ok else "FAIL"))

    # Any change to the header must break the proof of work.
    header.nonce = (result.nonce + 1) & 0xFFFFFFFF
    tamper_nonce = header.is_valid()
    header.nonce = result.nonce
    header.timestamp += 1
    tamper_time = header.is_valid()
    header.timestamp -= 1
    print("  nonce+1  still valid ? %s (expected NO)"
          % ("YES" if tamper_nonce else "NO"))
    print("  time+1   still valid ? %s (expected NO)"
          % ("YES" if tamper_time else "NO"))
    print()

    print("Difficulty vs expected work")
    print("  %-12s %-12s %-14s %s" % ("zero_bits", "bits", "difficulty",
                                       "expected_attempts"))
    for zb in (8, 12, 16, 20, 24):
        b = bits_for_zero_bits(zb)
        print("  %-12d 0x%08x   %-14.3e %.3e"
              % (zb, b, difficulty(b), expected_attempts(b)))
    print("  %-12s 0x%08x   %-14.3f %.3e"
          % ("mainnet-1", MAX_TARGET_BITS, difficulty(MAX_TARGET_BITS),
             expected_attempts(MAX_TARGET_BITS)))
    print("=" * 66)
    print("OK -- mined, verified, and forgeries rejected.")
    return 0 if (ok and not tamper_nonce and not tamper_time) else 1


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Bitcoin-style SHA-256 proof-of-work miner (educational)."
    )
    parser.add_argument("--demo", action="store_true",
                        help="mine a block, verify it, show difficulty table")
    parser.add_argument("--zeros", type=int, default=20,
                        help="target leading zero bits (default 20; "
                             "higher = harder)")
    parser.add_argument("--bits", type=lambda s: int(s, 0), default=None,
                        help="explicit compact bits, e.g. 0x1f0fffff "
                             "(overrides --zeros)")
    args = parser.parse_args()

    if args.bits is not None:
        header = _build_template(args.bits)
        result = mine(header)
        if result.found:
            header.nonce = result.nonce
            print("nonce=%d attempts=%d %.0f hash/s hash=%s valid=%s"
                  % (result.nonce, result.attempts, result.hashrate,
                     result.display_hash, header.is_valid()))
            return 0
        print("no nonce found in range")
        return 1

    # Default action is the demo.
    return run_demo(args.zeros)


if __name__ == "__main__":
    raise SystemExit(main())
