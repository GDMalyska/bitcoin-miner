#!/usr/bin/env python3
"""
miner.py - a small, honest Bitcoin miner in pure Python (standard library only).

What it does, for real:
  * Builds a genuine Bitcoin coinbase transaction (BIP34 block height,
    extranonce, one P2PKH output paying the block subsidy).
  * Computes the merkle root, assembles a real 80-byte block header.
  * Grinds the nonce with double-SHA256 until the block hash is below the
    target - the actual proof-of-work Bitcoin uses. When the 32-bit nonce
    runs out, it bumps the extranonce in the coinbase and re-computes the
    merkle root, exactly like production miners do.
  * Verifies the genesis block header against the real chain, so you can
    see the hashing is correct and not a toy imitation.

What it does NOT do:
  * Make money. Bitcoin is mined by warehouses of ASIC machines doing
    ~10^20 hashes/second. A Python CPU miner does ~10^5. At the real
    network difficulty (~10^23 target work) the expected wait for one
    block with this script is longer than the age of the universe by
    many orders of magnitude. This is for learning how mining works.

Usage:
  python3 miner.py verify        # check the genesis block header
  python3 miner.py mine          # mine a demo block (easy difficulty)
  python3 miner.py mine --zero-bits 24
  python3 miner.py benchmark     # measure your hashrate
"""

import argparse
import hashlib
import struct
import sys
import time

# ---------------------------------------------------------------- hashing

def sha256d(data: bytes) -> bytes:
    """Double SHA-256, the hash Bitcoin uses for blocks and transactions."""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def display_hash(internal: bytes) -> str:
    """Block/tx hashes are shown byte-reversed from their internal order."""
    return internal[::-1].hex()


# ---------------------------------------------------------------- varints

def varint(n: int) -> bytes:
    if n < 0xFD:
        return struct.pack("<B", n)
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


# ---------------------------------------------------------------- addresses

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58check_decode(addr: str) -> bytes:
    """Decode a legacy base58check address, return the 20-byte hash160."""
    num = 0
    for ch in addr:
        num = num * 58 + _B58.index(ch)
    raw = num.to_bytes(25, "big")
    payload, checksum = raw[:-4], raw[-4:]
    assert hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4] == checksum, \
        "bad address checksum"
    assert payload[0] == 0x00, "only mainnet P2PKH (version 0x00) supported"
    return payload[1:]


def p2pkh_script(hash160: bytes) -> bytes:
    # OP_DUP OP_HASH160 <hash160> OP_EQUALVERIFY OP_CHECKSIG
    return b"\x76\xa9\x14" + hash160 + b"\x88\xac"


# ---------------------------------------------------------------- transactions

def push_data(data: bytes) -> bytes:
    assert len(data) < 0x4C
    return bytes([len(data)]) + data


def push_int(n: int) -> bytes:
    """Minimal little-endian script push of an integer (for BIP34 height)."""
    if n == 0:
        return b"\x00"
    raw = n.to_bytes((n.bit_length() + 7) // 8, "little")
    if raw[-1] & 0x80:
        raw += b"\x00"
    return push_data(raw)


def build_coinbase(height: int, extranonce: int, script_pubkey: bytes,
                   subsidy_satoshis: int, message: bytes = b"") -> bytes:
    """A real coinbase transaction: no inputs, one output paying the miner."""
    script_sig = push_int(height) + push_int(extranonce) + push_data(message)
    tx = struct.pack("<I", 1)                       # version
    tx += varint(1)                                 # 1 input
    tx += b"\x00" * 32                              # null prevout hash
    tx += struct.pack("<I", 0xFFFFFFFF)             # prevout index
    tx += varint(len(script_sig)) + script_sig      # scriptSig
    tx += struct.pack("<I", 0xFFFFFFFF)             # sequence
    tx += varint(1)                                 # 1 output
    tx += struct.pack("<Q", subsidy_satoshis)       # value
    tx += varint(len(script_pubkey)) + script_pubkey
    tx += struct.pack("<I", 0)                      # locktime
    return tx


def merkle_root(txids: list) -> bytes:
    """Standard Bitcoin merkle root over internal-order txids."""
    layer = list(txids)
    while len(layer) > 1:
        if len(layer) % 2:
            layer.append(layer[-1])
        layer = [sha256d(layer[i] + layer[i + 1])
                 for i in range(0, len(layer), 2)]
    return layer[0]


# ---------------------------------------------------------------- blocks

def bits_to_target(bits: int) -> int:
    exponent = bits >> 24
    mantissa = bits & 0x007FFFFF
    if exponent <= 3:
        return mantissa >> (8 * (3 - exponent))
    return mantissa << (8 * (exponent - 3))


def build_header(version: int, prevhash_display: str, merkle: bytes,
                 timestamp: int, bits: int, nonce: int) -> bytes:
    header = struct.pack("<I", version)
    header += bytes.fromhex(prevhash_display)[::-1]  # to internal order
    header += merkle
    header += struct.pack("<III", timestamp, bits, nonce)
    assert len(header) == 80
    return header


# ---------------------------------------------------------------- commands

GENESIS = {
    "version": 1,
    "prevhash": "00" * 32,
    # merkle root (display order) of the single genesis coinbase tx
    "merkle_display":
        "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b",
    "time": 1231006505,
    "bits": 0x1D00FFFF,
    "nonce": 2083236893,
    "hash":
        "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
}


def cmd_verify(_args) -> int:
    merkle = bytes.fromhex(GENESIS["merkle_display"])[::-1]
    header = build_header(GENESIS["version"], GENESIS["prevhash"], merkle,
                          GENESIS["time"], GENESIS["bits"], GENESIS["nonce"])
    digest = sha256d(header)
    got = display_hash(digest)
    target = bits_to_target(GENESIS["bits"])
    print("Genesis block header check")
    print(f"  computed hash : {got}")
    print(f"  expected hash : {GENESIS['hash']}")
    print(f"  hash < target : {int.from_bytes(digest, 'little') < target}")
    ok = got == GENESIS["hash"]
    print("  RESULT        :", "PASS - hashing matches the real Bitcoin chain"
          if ok else "FAIL")
    return 0 if ok else 1


def cmd_mine(args) -> int:
    target = (1 << (256 - args.zero_bits)) - 1
    hash160 = base58check_decode(args.address)
    script = p2pkh_script(hash160)
    prevhash = args.prevhash
    subsidy = 312_500_000  # 3.125 BTC, the subsidy since the April 2024 halving

    print(f"Mining a block on top of {prevhash[:16]}...")
    print(f"Target: hash must have at least {args.zero_bits} leading zero bits")
    print(f"Payout: {subsidy / 1e8} BTC to {args.address}")
    print("Grinding... (Ctrl+C to stop)")

    extranonce = 0
    total_hashes = 0
    start = time.time()
    last_report = start
    try:
        while True:
            coinbase = build_coinbase(args.height, extranonce, script,
                                      subsidy, b"mined by miner.py")
            root = merkle_root([sha256d(coinbase)])
            timestamp = int(time.time())
            nonce = 0
            while nonce <= 0xFFFFFFFF:
                header = build_header(0x20000000, prevhash, root,
                                      timestamp, 0x1D00FFFF, nonce)
                digest = sha256d(header)
                total_hashes += 1
                if int.from_bytes(digest, "little") <= target:
                    elapsed = time.time() - start
                    print(f"\n*** BLOCK FOUND ***")
                    print(f"  block hash : {display_hash(digest)}")
                    print(f"  nonce      : {nonce}")
                    print(f"  extranonce : {extranonce}")
                    print(f"  hashes     : {total_hashes:,}")
                    print(f"  time       : {elapsed:.1f}s "
                          f"({total_hashes / elapsed:,.0f} hashes/sec)")
                    print(f"  header     : {header.hex()}")
                    return 0
                nonce += 1
                now = time.time()
                if now - last_report >= 2:
                    rate = total_hashes / (now - start)
                    print(f"  {total_hashes:,} hashes, {rate:,.0f} h/s, "
                          f"extranonce {extranonce}", end="\r")
                    last_report = now
            extranonce += 1  # nonce space exhausted: change the coinbase
    except KeyboardInterrupt:
        print(f"\nStopped after {total_hashes:,} hashes.")
        return 130


def cmd_benchmark(args) -> int:
    header = b"\x00" * 80
    n = 0
    start = time.time()
    deadline = start + args.seconds
    while time.time() < deadline:
        for nonce in range(10_000):
            sha256d(header[:76] + struct.pack("<I", nonce))
            n += 1
    elapsed = time.time() - start
    rate = n / elapsed
    print(f"{n:,} hashes in {elapsed:.1f}s = {rate:,.0f} hashes/sec")
    print()
    print("For scale: the Bitcoin network does roughly")
    print("600,000,000,000,000,000,000 hashes/sec (600 exahashes).")
    print(f"Your rate is about 1 / {6e20 / rate:,.0f} of the network.")
    print("At the real network difficulty, your expected wait for one")
    print("block at this speed exceeds the age of the universe.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="A small, honest Bitcoin miner.")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("verify", help="verify the genesis block header")

    p_mine = sub.add_parser("mine", help="mine a demo block at easy difficulty")
    p_mine.add_argument("--zero-bits", type=int, default=20,
                        help="leading zero bits required (default 20; "
                             "real Bitcoin needs ~76+ and rising)")
    p_mine.add_argument("--height", type=int, default=920_000,
                        help="block height to put in the coinbase")
    p_mine.add_argument("--prevhash", default=GENESIS["hash"],
                        help="previous block hash (display order)")
    p_mine.add_argument("--address",
                        default="1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
                        help="legacy P2PKH address to pay the subsidy to")

    p_bench = sub.add_parser("benchmark", help="measure your hashrate")
    p_bench.add_argument("--seconds", type=int, default=10)

    args = parser.parse_args()
    return {"verify": cmd_verify, "mine": cmd_mine,
            "benchmark": cmd_benchmark}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
