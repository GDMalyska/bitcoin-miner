# bitcoin-miner

A small, honest Bitcoin miner in pure Python — standard library only, no
dependencies. It does the real thing:

- Builds a genuine coinbase transaction (BIP34 block height, extranonce,
  one P2PKH output paying the current 3.125 BTC subsidy)
- Computes the merkle root and assembles a real 80-byte block header
- Grinds the nonce with double-SHA256 until the block hash is below the
  target — the actual proof-of-work Bitcoin uses
- When the 32-bit nonce runs out, it bumps the extranonce in the coinbase
  and recomputes the merkle root, exactly like production miners
- Verifies the genesis block header against the real chain, so you can
  confirm the hashing is correct and not a toy imitation

## Run it

```bash
python3 miner.py verify       # check the genesis block header (should PASS)
python3 miner.py mine         # mine a demo block at easy difficulty
python3 miner.py mine --zero-bits 24
python3 miner.py benchmark    # measure your hashrate
```

## The honest part

This will not make money, and nothing like it can. Bitcoin is mined by
warehouses of ASIC machines running at roughly 600 exahashes per second
combined. This script does on the order of 100,000 hashes per second. At
the real network difficulty, the expected wait for one block at that rate
is longer than the age of the universe by many orders of magnitude.

The demo mode mines at a toy difficulty (20 leading zero bits instead of
the ~76+ the real network currently requires) so you can watch a block
actually get found. Everything else — the transactions, the header format,
the hashing — is the genuine article.

## Why

Built to learn how mining actually works under the hood: coinbase
transactions, merkle roots, block headers, targets, and nonce grinding.
