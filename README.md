# sha256-pow-miner

**A from-scratch, Bitcoin-accurate SHA-256 proof-of-work miner in pure Python -- build the 80-byte block header, double-hash it, and grind nonces until you beat the target.**

## What this is

This is a faithful, tiny implementation of Bitcoin's proof-of-work (PoW) -- the mechanism that makes a decentralized ledger expensive to rewrite and lets nodes agree on one chain without a trusted party. A miner assembles an 80-byte block header, runs it through **double SHA-256**, and repeatedly changes the 4-byte `nonce` until the resulting hash, read as a number, falls at or below a difficulty **target**. Finding such a nonce is hard (pure brute force) but checking it is instant -- that asymmetry *is* the "work" that secures the chain.

I built it to understand the real wire format and math, not a hand-wavy analogy: it validates against the actual **Bitcoin genesis block**, reproducing block hash `000000000019d668...` byte-for-byte.

## How it works

1. **Block header (80 bytes).** Fields are concatenated little-endian, matching Bitcoin's serialization:

   | field | size | notes |
   |-------|------|-------|
   | `version` | 4 B | LE uint32 |
   | `prev_hash` | 32 B | previous block hash, internal (byte-reversed) order |
   | `merkle_root` | 32 B | root of the transaction tree, internal order |
   | `time` | 4 B | LE uint32 unix time |
   | `bits` | 4 B | compact difficulty target |
   | `nonce` | 4 B | LE uint32, the search variable |

2. **Double SHA-256.** `hash = SHA256(SHA256(header))`. The 32-byte digest is interpreted as a **little-endian** 256-bit integer (which is why a valid block hash shows leading zeros when printed in the usual big-endian explorer form).

3. **Compact `bits` -> target.** The 4-byte `bits` word packs an exponent (top byte) and a 3-byte mantissa: `target = mantissa * 256**(exponent - 3)`. Genesis `bits = 0x1d00ffff` decodes to the maximum target and defines *difficulty 1*.

4. **Validity rule.** The header is a valid block iff `hash_int <= target`. Smaller target => fewer acceptable hashes => more leading zeros required => more work.

5. **Mining = search.** Only the trailing 4 nonce bytes change, so I hash a fixed 76-byte prefix plus the packed nonce and increment `nonce = 0, 1, 2, ...`. On average you must try about `2**256 / (target + 1)` hashes to win, so the expected work grows exactly with difficulty.

6. **Merkle root.** Transaction ids are paired and double-SHA-256'd level by level (the last node is duplicated when a level has an odd count) until a single 32-byte root remains -- that root is what commits every transaction into the header.

## Features

- Real 80-byte block header serialization (little-endian fields, internal-order hash fields).
- Correct **double SHA-256** block hashing.
- Full **compact `bits` <-> 256-bit target** codec, including the signed-mantissa edge case (`GetCompact`/`SetCompact` behavior).
- Nonce search with a prefix optimization; reports **attempts, elapsed time, and hashrate**.
- Independent **verification** that the found nonce meets the target, plus tamper checks (changing nonce / time / merkle root breaks the PoW).
- **Merkle root** builder with odd-count last-node duplication.
- Difficulty helpers: `difficulty()` (relative to genesis) and `expected_attempts()`, shown as a table.
- Validated against the **Bitcoin genesis block** and mathematically hand-checked merkle cases -- 23 assertions, zero dependencies.

## Tech stack

- **Python 3.8+** (developed on 3.13), standard library only: `hashlib`, `struct`, `dataclasses`, `argparse`, `time`.
- No third-party packages, no build step.

## Installation

```bash
git clone https://github.com/arpitgupta369/sha256-pow-miner.git
cd sha256-pow-miner
# nothing to install -- pure standard library
python --version   # 3.8 or newer
```

## Usage

Mine a demo block, verify it, and print the difficulty table:

```bash
python miner.py --demo --zeros 20
```

Expected output (the found `nonce`/`attempts` are deterministic for the fixed template; elapsed time and hashrate vary by machine):

```
==================================================================
  sha256-pow-miner  --  Bitcoin-style proof of work (educational)
==================================================================
Block template
  version    : 0x20000000
  prev_hash  : c8d13b463acfb1756eaa52cc70839477eb81589e05d87e2b0834c791214b927d
  merkleroot : 060644d7f3b403f1fa5d5855e2e834e59ea45898f002bfd7c66b7b763f387741
  timestamp  : 1700000000

Difficulty
  requested leading zero bits : 20
  bits (compact)              : 0x1e0fffff
  target                      : 0x00000fffff000000000000000000000000000000000000000000000000000000
  difficulty (vs genesis max) : 2.441e-04
  expected attempts (mean)    : 1.049e+06

Mining (varying the 4-byte nonce, this can take a moment)...
  FOUND nonce  : 105351  (0x00019b87)
  attempts     : 105352
  elapsed      : 0.327 s
  hashrate     : 321770 hash/s
  block hash   : 0000068f4a363f622327ff912eb22af60bcf4de8202ced8c6b06a418f50bd993

Verification
  hash_int <= target ? PASS
  nonce+1  still valid ? NO (expected NO)
  time+1   still valid ? NO (expected NO)

Difficulty vs expected work
  zero_bits    bits         difficulty     expected_attempts
  8            0x2000ffff   5.960e-08      2.560e+02
  12           0x1f0fffff   9.537e-07      4.096e+03
  16           0x1f00ffff   1.526e-05      6.554e+04
  20           0x1e0fffff   2.441e-04      1.049e+06
  24           0x1e00ffff   3.906e-03      1.678e+07
  mainnet-1    0x1d00ffff   1.000          4.295e+09
==================================================================
OK -- mined, verified, and forgeries rejected.
```

Other commands:

```bash
python miner.py --demo --zeros 24     # harder: ~16x more expected work
python miner.py --bits 0x1f00ffff     # mine against an explicit compact target
python test_miner.py                  # run the 23-assertion correctness suite
```

## Project structure

```
sha256-pow-miner/
|-- miner.py         # header, compact-target codec, merkle root, mining loop, CLI/demo
|-- test_miner.py    # 23 assertions: genesis block vector, compact codec, merkle, mine+verify
|-- README.md
|-- LICENSE
`-- .gitignore
```

## A note on the toy parameters

The **algorithm and byte layout are the real thing** (proven by the genesis-block vector). What I scaled down is only the *difficulty*: the demo asks for ~20 leading zero bits so a single-threaded Python loop wins in a fraction of a second, whereas Bitcoin mainnet currently needs on the order of `2**70+` hashes per block. The nonce search here is also single-threaded and uses no SHA-256 midstate caching, so the hashrate is many orders of magnitude below real ASICs. None of that changes correctness -- a block found here would be accepted by these same rules; it just wouldn't meet mainnet difficulty.

## Security / Educational disclaimer

**This is an educational / reference implementation. It is NOT audited, NOT constant-time, NOT performance-hardened, and NOT for production or real funds.** It runs at toy difficulty and single-threaded pure Python; do not point it at any real network. The nonce is a public counter, so a plain integer loop is correct here -- but note that any *secret* material in real blockchain code (wallet keys, signature nonces) must come from `secrets` / `os.urandom`, never Python's `random` module. Use this to learn how proof-of-work actually works, nothing more.

---

Built by **Arpit Gupta** - [GitHub](https://github.com/arpitgupta369) . [LinkedIn](https://linkedin.com/in/arpit-gupta-060b302a7/)
