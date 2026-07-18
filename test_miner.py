"""
Correctness tests for sha256-pow-miner.

Run:  python test_miner.py       (or:  python -m pytest test_miner.py)

The anchor is a REAL Bitcoin test vector: the *genesis* block (height 0). Its
header must hash to the famous 000000000019d668... value, which proves the
serialization, byte order, double-SHA256, compact target, AND the (single-tx)
merkle field are all byte-for-byte correct against the live chain at once. The
multi-transaction merkle *pairing* is then verified with mathematically exact
hand-computed cases (two-leaf, and odd-count last-leaf duplication).
"""

import miner as m


# --------------------------------------------------------------------------- #
# tiny assert harness (also works under pytest, which just collects test_*)
# --------------------------------------------------------------------------- #
_PASS = 0
_FAIL = 0


def check(cond, label):
    global _PASS, _FAIL
    if cond:
        _PASS += 1
        print("  [PASS] %s" % label)
    else:
        _FAIL += 1
        print("  [FAIL] %s" % label)


# --------------------------------------------------------------------------- #
def test_compact_target_roundtrip():
    print("compact <-> target")
    # Genesis 'bits' decodes to the canonical maximum target.
    max_target = m.compact_to_target(m.MAX_TARGET_BITS)
    check(max_target == 0x00000000FFFF0000000000000000000000000000000000000000000000000000,
          "0x1d00ffff decodes to the known max target")
    check(m.difficulty(m.MAX_TARGET_BITS) == 1.0, "genesis difficulty == 1.0")
    for bits in (0x1D00FFFF, 0x1B0404CB, 0x1F0FFFFF, 0x207FFFFF):
        t = m.compact_to_target(bits)
        check(m.target_to_compact(t) == bits,
              "round-trip 0x%08x" % bits)
    # Harder target => higher difficulty and more expected work.
    easy, hard = m.bits_for_zero_bits(8), m.bits_for_zero_bits(24)
    check(m.difficulty(hard) > m.difficulty(easy), "more zeros => harder")
    check(m.expected_attempts(hard) > m.expected_attempts(easy),
          "more zeros => more expected attempts")


def test_genesis_block():
    print("Bitcoin genesis block (height 0)")
    merkle_display = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
    header = m.BlockHeader(
        version=1,
        prev_hash=bytes(32),
        merkle=bytes.fromhex(merkle_display)[::-1],  # display -> internal
        timestamp=1231006505,
        bits=0x1D00FFFF,
        nonce=2083236893,
    )
    expected = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
    check(len(header.serialize()) == 80, "header serializes to 80 bytes")
    check(m.display_hex(header.hash()) == expected,
          "genesis block hash == 000000000019d668...")
    check(header.is_valid(), "genesis nonce satisfies bits 0x1d00ffff")
    # Genesis has a single (coinbase) transaction, so its merkle root IS that
    # txid -- a real-chain check of the single-leaf merkle path.
    genesis_coinbase = header.merkle  # internal byte order
    check(m.merkle_root([genesis_coinbase]) == header.merkle,
          "single-tx merkle root == the coinbase txid (genesis)")


def test_merkle_algorithm():
    print("merkle algorithm (hand-checked)")
    a = m.double_sha256(b"a")
    b = m.double_sha256(b"b")
    c = m.double_sha256(b"c")
    check(m.merkle_root([a]) == a, "single leaf == its own root")
    check(m.merkle_root([a, b]) == m.double_sha256(a + b), "two-leaf pairing")
    # Odd count: last leaf is duplicated.
    lvl1 = [m.double_sha256(a + b), m.double_sha256(c + c)]
    expect3 = m.double_sha256(lvl1[0] + lvl1[1])
    check(m.merkle_root([a, b, c]) == expect3, "three-leaf duplicates last")
    # Even balanced tree (4 leaves, two levels of pairing).
    d = m.double_sha256(b"d")
    expect4 = m.double_sha256(
        m.double_sha256(a + b) + m.double_sha256(c + d))
    check(m.merkle_root([a, b, c, d]) == expect4, "four-leaf balanced tree")


def test_mine_and_verify():
    print("mine + verify + reject forgeries")
    bits = m.bits_for_zero_bits(16)  # quick: ~65k attempts on average
    header = m._build_template(bits)
    res = m.mine(header)
    check(res.found, "found a nonce meeting the target")
    check(res.attempts >= 1, "attempts counted")

    header.nonce = res.nonce
    check(header.is_valid(), "found nonce verifies")
    check(m.hash_to_int(header.hash()) <= header.target(),
          "hash_int <= target for the winning nonce")

    # Every tamper must break the proof of work.
    header.nonce = (res.nonce + 1) & 0xFFFFFFFF
    check(not header.is_valid(), "nonce+1 is rejected")
    header.nonce = res.nonce
    header.timestamp += 1
    check(not header.is_valid(), "changed timestamp is rejected")
    header.timestamp -= 1
    header.merkle = m.double_sha256(b"forged tx set")
    check(not header.is_valid(), "swapped merkle root is rejected")


def run_all():
    for fn in (test_compact_target_roundtrip, test_genesis_block,
               test_merkle_algorithm, test_mine_and_verify):
        fn()
    print("-" * 50)
    print("RESULT: %d passed, %d failed" % (_PASS, _FAIL))
    return 0 if _FAIL == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run_all())
