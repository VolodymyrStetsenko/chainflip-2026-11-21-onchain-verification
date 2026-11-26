#!/usr/bin/env python3
"""Read-only verification of public facts about the Chainflip vault theft of 21 November 2026.

Every request is a read: JSON-RPC calls to Ethereum and to the Chainflip State Chain, and GET
requests to a Bitcoin Esplora API. Standard library only.

Environment:
  ETH_RPC_URL  Ethereum mainnet RPC with archive state and eth_getLogs (required)
  LOG_RANGE    maximum block range per eth_getLogs request (default 10)
  BTC_API      Esplora API base URL (default https://mempool.space/api)
  CF_RPC       Chainflip State Chain RPC with archive state (default https://mainnet-rpc.chainflip.io)

Writes results/verification.md and results/signatures.csv. Exits with status 1 if any check fails.
"""

import csv
import datetime as dt
import hashlib
import json
import os
import struct
import sys
import time
import urllib.request

ETH_RPC = os.environ.get("ETH_RPC_URL")
LOG_RANGE = int(os.environ.get("LOG_RANGE", "10"))
BTC_API = os.environ.get("BTC_API", "https://mempool.space/api").rstrip("/")
CF_RPC = os.environ.get("CF_RPC", "https://mainnet-rpc.chainflip.io")
UA = {"User-Agent": "chainflip-onchain-verification/1.0", "Content-Type": "application/json"}

# Ethereum
VAULT = "0xf5e10380213880111522dd0efd3dbb45b9f62bcc"
KEY_MANAGER = "0xcd351d3626dc244730796a3168d315168ebf08be"
GATEWAY = "0x6995ab7c4d7f4b03f467cf4c8e920427d9621dbd"
USDC = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
USDT = "0xdac17f958d2ee523a2206206994597c13d831ec7"
ETH_THEFT_TX = "0xc928950f79b4e4697af674310d1f3a08c2659adc4d60e719f3af90ab023ff20f"
ETH_THEFT_BLOCK = 26461896
ETH_KEY_CHANGE_TX = "0xc9585068e49afee59ac68b3972acc17c8be3a47aff42f0e4ea61a94a882610f8"
ETH_KEY_CHANGE_BLOCK = 26462408
SUSPEND_TX = "0xe1da5d56301ca4cf91c5b1808662985e9084554f21368786bf112b75b0fb8ffd"
SUSPEND_BLOCK = 26462741
SIG_SCAN = (26461640, 26462420)  # 07:10:59 drain at 26461896; key change at 26462408
# Consecutive aggregate-key changes on the KeyManager (each one's old key is the previous one's new key).
KEY_CHANGES = [
    "0x64cb1fd64ab8ed1b29c506b937be5247ad2eb5db2f932e9efc0fae21686caf41",
    "0xa7ccf1956dc17fe061b55d5d2ae57dd98cca28a44d75d2d135d438dfd62295b8",
    "0x39c7575307cd43511eaf5129039c65d4e5261880cf5924f17b96b72ba312b7a8",
    ETH_KEY_CHANGE_TX,
    "0x9ff20aa590ea0f741394270a3da3d436f18f9a8ffffb5c2b8243eb07a84f8f7c",
    "0xc4bbe1e959a2997ca9157fefa800bbbfdb676eca0ed7511cdf644a83cbc0f722",
    "0x49aed8e3b2c7f8b1b895e1f5e20290d5ff6fe805d1a33c56829f505c53631d15",
]
THEFT_SENDER = "0x78fa4ac270db14886033e95b9b9e93f887aa2db0"
SENDER_FUNDING_TX = "0xd6d3554c88eb1d39c4471c82c6aa4b65f3180d9e6b0d5a09140cf1643d517fa8"
RECEIVER = "0x7d14a719072da80076b4edcec3e3401209d21eaf"
HOP = "0xfd24197ef8503dd5dd18f30c7b86a77910d3b080"
HOP_OUT_TXS = [
    "0xc0cda816eb8cc1d02222ff2a3710e6c8653516504085480bb0574e2fd4c55ba4",
    "0xf099723577705720873851c727704061c26c7790c12883212d05c4eb13c3860e",
    "0x5813fe3cd5c5f7cc5e112ebf7f8ee4953c0eeb4fd63b9e604c78bbe062428838",
]
TORNADO_POOLS = ["0xa160cdab225685da1d56aa342ad8841c3b53f291", "0x47ce0c6ed5b0ce3d3a51fdb1c52dc66a7c3c2936"]
FUNDING_TX = "0xc1c0d2e6689d66979a587ae058b4983983ffb579af2e63e82215c26c35379742"

SEL_AGG_KEY = "0xd5b9c036"  # getAggregateKey()
SEL_NONCE_USED = "0xd5259c29"  # isNonceUsedByAggKey(uint256)
SEL_SUSPENDED = "0x29b74201"  # getSuspendedState()
SEL_GOV_KEY = "0xcd1b4d20"  # getGovernanceKey()
SEL_BALANCE = "0x70a08231"  # balanceOf(address)
SEL_DENOMINATION = "0x8bca6d16"  # denomination()
SEL_TRANSFER_BATCH = "0xdf5ed9ea"  # transferBatch((uint256,uint256,address),(address,address,uint256)[])
T_SIG_ACCEPTED = "0xe2688b6900b89a8dc9b790e8ad7e598062004db7e424b7781144ffccf76c734b"
T_AGG_KEY_SET = "0x5cba64f32f2576e404f74394dc04611cce7416e299c94db0667d4e315e852521"
T_SUSPENDED = "0x58e6c20b68c19f4d8dbc6206267af40b288342464b433205bb41e5b65c4016da"
T_FUNDED = "0xc1b5c1b3c1e294059714af16e812402029c9d8bf1d0d89770d3ff069dddc48db"
T_TC_DEPOSIT = "0xa945e51eec50ab98c161376f0db4cf2aeba3ec92755fe2fcd388bdbbb80ff196"
T_TC_WITHDRAWAL = "0xe9e508bad6d4c3227e881ca19068f099da81b5164dd6d62b2eaf1e8bc6c34931"

# Bitcoin
BTC_VAULT = "bc1pypc0kf38v59qhkf0h4nnhxqtn7yjxukpaakasge76azn6hnzrvusyssp94"
BTC_THEFTS = {
    "20262de39ec3331d78be2b87f18c90cb2ee30363311dd43def14c3aecf155b7a": ("bc1qmj0x9pkyup07j09axvvr6aquqfsdw254nlz5lz", 12286137042),
    "bc010685d63ac43477eda016118cb5e0f164d3836577ef920851af374a122b01": ("bc1qp5r8aemhg8pxytlhcn43k8ptc6l6y03vxud5pr", 1048283731),
}
BTC_THEFT_1, BTC_THEFT_2 = list(BTC_THEFTS)
BTC_HOLDINGS = {"bc1qm777twlzmelyutungyfw65ykn2l5kn68e6v4g6": 12286136932, "bc1qp5r8aemhg8pxytlhcn43k8ptc6l6y03vxud5pr": 1048283731}
BTC_WINDOW = ("2026-11-21T06:00:00", "2026-11-21T12:00:00")

# Chainflip State Chain
ATTACKER = "cFMH2YX722cFGNemZ5tbZnq7XvYZ3xWyTRdLrW1cLgyrJtEKe"
CF_INDEX = (15787200, 15791300)  # 21 Nov ~05:30 to ~12:20 UTC

checks = []


def check(section, text, ok, evidence=""):
    checks.append((section, text, bool(ok), evidence))
    print(f"  {'PASS' if ok else 'FAIL'}  {text}" + (f"  [{evidence}]" if evidence else ""), flush=True)


# --------------------------------------------------------------------------- transport

def _post(url, payload):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers=UA)
    return json.load(urllib.request.urlopen(req, timeout=90))


def rpc(url, method, params):
    err = None
    for attempt in range(6):
        try:
            res = _post(url, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
            if "error" in res:
                raise RuntimeError(f"{method}: {res['error']}")
            return res["result"]
        except Exception as e:  # noqa: BLE001 - retry any transport or server error
            err = e
            time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"{method} failed after retries: {err}")


def rpc_batch(url, calls, size=50):
    out = []
    for i in range(0, len(calls), size):
        chunk = calls[i:i + size]
        payload = [{"jsonrpc": "2.0", "id": j, "method": m, "params": p} for j, (m, p) in enumerate(chunk)]
        err = None
        for attempt in range(6):
            try:
                res = _post(url, payload)
                by_id = {r["id"]: r for r in res}
                if any("error" in by_id[j] for j in range(len(chunk))):
                    raise RuntimeError(next(by_id[j]["error"] for j in range(len(chunk)) if "error" in by_id[j]))
                out += [by_id[j]["result"] for j in range(len(chunk))]
                break
            except Exception as e:  # noqa: BLE001
                err = e
                time.sleep(1.5 * (attempt + 1))
        else:
            raise RuntimeError(f"batch failed after retries: {err}")
    return out


def http_json(path):
    err = None
    for attempt in range(6):
        try:
            req = urllib.request.Request(BTC_API + path, headers={"User-Agent": UA["User-Agent"]})
            return json.load(urllib.request.urlopen(req, timeout=60))
        except Exception as e:  # noqa: BLE001
            err = e
            time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"GET {path} failed: {err}")


def utc(ts):
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def ts_of(iso):
    return dt.datetime.fromisoformat(iso).replace(tzinfo=dt.timezone.utc).timestamp()


# --------------------------------------------------------------------------- hashing (Substrate storage keys, SS58)

_P1, _P2, _P3, _P4, _P5 = (11400714785074694791, 14029467366897019727, 1609587929392839161,
                           9650029242287828579, 2870177450012600261)
_M = (1 << 64) - 1


def _rotl(x, r):
    return ((x << r) | (x >> (64 - r))) & _M


def _round(acc, lane):
    return (_rotl((acc + lane * _P2) & _M, 31) * _P1) & _M


def xxh64(data, seed=0):
    n, i = len(data), 0
    if n >= 32:
        v = [(seed + _P1 + _P2) & _M, (seed + _P2) & _M, seed, (seed - _P1) & _M]
        while i + 32 <= n:
            for j in range(4):
                v[j] = _round(v[j], struct.unpack_from("<Q", data, i + 8 * j)[0])
            i += 32
        h = (_rotl(v[0], 1) + _rotl(v[1], 7) + _rotl(v[2], 12) + _rotl(v[3], 18)) & _M
        for x in v:
            h = ((h ^ _round(0, x)) * _P1 + _P4) & _M
    else:
        h = (seed + _P5) & _M
    h = (h + n) & _M
    while i + 8 <= n:
        h = (_rotl(h ^ _round(0, struct.unpack_from("<Q", data, i)[0]), 27) * _P1 + _P4) & _M
        i += 8
    if i + 4 <= n:
        h = (_rotl(h ^ ((struct.unpack_from("<I", data, i)[0] * _P1) & _M), 23) * _P2 + _P3) & _M
        i += 4
    while i < n:
        h = (_rotl(h ^ ((data[i] * _P5) & _M), 11) * _P1) & _M
        i += 1
    h ^= h >> 33
    h = (h * _P2) & _M
    h ^= h >> 29
    h = (h * _P3) & _M
    return h ^ (h >> 32)


def twox128(name):
    b = name.encode()
    return struct.pack("<Q", xxh64(b, 0)).hex() + struct.pack("<Q", xxh64(b, 1)).hex()


def twox64concat(b):
    return struct.pack("<Q", xxh64(b, 0)).hex() + b.hex()


def blake2_128concat(b):
    return hashlib.blake2b(b, digest_size=16).hexdigest() + b.hex()


def ss58_decode(addr):
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = 0
    for c in addr:
        n = n * 58 + alphabet.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    body, checksum = raw[:-2], raw[-2:]
    if hashlib.blake2b(b"SS58PRE" + body, digest_size=64).digest()[:2] != checksum:
        raise ValueError("bad SS58 checksum")
    return body[1 if raw[0] < 64 else 2:]


def scale_compact(b, i=0):
    mode = b[i] & 3
    if mode == 0:
        return b[i] >> 2, i + 1
    if mode == 1:
        return int.from_bytes(b[i:i + 2], "little") >> 2, i + 2
    if mode == 2:
        return int.from_bytes(b[i:i + 4], "little") >> 2, i + 4
    size = (b[i] >> 2) + 4
    return int.from_bytes(b[i + 1:i + 1 + size], "little"), i + 1 + size


assert twox128("System") == "26aa394eea5630e07c48ae0c9558cef7"

# --------------------------------------------------------------------------- Ethereum helpers


def eth(method, params):
    return rpc(ETH_RPC, method, params)


def eth_call(to, data, block):
    return eth("eth_call", [{"to": to, "data": data}, hex(block)])


def words(data):
    h = data[2:]
    return [h[i:i + 64] for i in range(0, len(h), 64)]


def addr_word(address):
    return address[2:].rjust(64, "0")


def eth_block_time(block):
    return int(eth("eth_getBlockByNumber", [hex(block), False])["timestamp"], 16)


def agg_key(block):
    w = words(eth_call(KEY_MANAGER, SEL_AGG_KEY, block))
    return w[0], int(w[1], 16)


def erc20_balance(token, holder, block):
    return int(eth_call(token, SEL_BALANCE + addr_word(holder), block), 16)


def eth_balance(holder, block):
    return int(eth("eth_getBalance", [holder, hex(block)]), 16)


def get_logs(address, topic0, start, end):
    logs = []
    for s in range(start, end + 1, LOG_RANGE):
        logs += eth("eth_getLogs", [{"address": address, "topics": [topic0],
                                     "fromBlock": hex(s), "toBlock": hex(min(s + LOG_RANGE - 1, end))}])
    return logs


# --------------------------------------------------------------------------- State Chain helpers

TS_KEY = "0x" + twox128("Timestamp") + twox128("Now")


class StateChain:
    def __init__(self):
        lo, hi = CF_INDEX
        numbers = list(range(lo, hi + 1))
        hashes = rpc_batch(CF_RPC, [("chain_getBlockHash", [n]) for n in numbers])
        stamps = rpc_batch(CF_RPC, [("state_getStorage", [TS_KEY, h]) for h in hashes])
        self.hash = dict(zip(numbers, hashes))
        self.time = {n: int.from_bytes(bytes.fromhex(s[2:]), "little") / 1000 for n, s in zip(numbers, stamps)}
        self.lo, self.hi = lo, hi

    def block_hash(self, n):
        if n not in self.hash:
            self.hash[n] = rpc(CF_RPC, "chain_getBlockHash", [n])
        return self.hash[n]

    def block_time(self, n):
        if n not in self.time:
            s = rpc(CF_RPC, "state_getStorage", [TS_KEY, self.block_hash(n)])
            self.time[n] = int.from_bytes(bytes.fromhex(s[2:]), "little") / 1000
        return self.time[n]

    def last_block_at(self, ts):
        """Last indexed State Chain block whose timestamp is <= ts."""
        candidates = [n for n in range(self.lo, self.hi + 1) if self.time[n] <= ts]
        return max(candidates)

    def storage(self, key, n):
        return rpc(CF_RPC, "state_getStorage", [key, self.block_hash(n)])

    def call(self, method, n, *args):
        return rpc(CF_RPC, method, [*args, self.block_hash(n)])

    def first_block(self, lo, hi, predicate):
        """Smallest n in (lo, hi] with predicate(n) true, given predicate(lo) false and predicate(hi) true."""
        if predicate(lo) or not predicate(hi):
            raise RuntimeError(f"predicate does not change between {lo} and {hi}")
        while hi - lo > 1:
            mid = (lo + hi) // 2
            if predicate(mid):
                hi = mid
            else:
                lo = mid
        return hi

    def registry_hits(self, instance, out_id, center, offsets):
        """State Chain blocks (relative to center) at which out_id is a key of TransactionOutIdToBroadcastId."""
        key = "0x" + twox128(instance) + twox128("TransactionOutIdToBroadcastId") + twox64concat(out_id)
        blocks = [center + o for o in offsets if self.lo <= center + o <= self.hi]
        values = rpc_batch(CF_RPC, [("state_getStorage", [key, self.hash[n]]) for n in blocks])
        return [(n - center, int.from_bytes(bytes.fromhex(v[2:10]), "little")) for n, v in zip(blocks, values) if v]


def requested_by_protocol(sc, instance, out_id, chain_time, dense):
    """Look the signed transaction up in the State Chain's broadcast registry around its inclusion time.

    Protocol-signed transactions are entered into TransactionOutIdToBroadcastId when the threshold
    signature is ready and removed once their success is witnessed, so they are present around the
    moment of inclusion. dense=True scans every block from 60 minutes before to 30 minutes after.
    """
    center = sc.last_block_at(chain_time)
    windows = [range(-600, 301)] if dense else [range(-5, 25), range(25, 120), range(-60, -5)]
    checked = []
    for w in windows:
        checked += list(w)
        hits = sc.registry_hits(instance, out_id, center, list(w))
        if hits:
            return True, hits[0][1], center, (min(checked), max(checked))
    return False, None, center, (min(checked), max(checked))


# --------------------------------------------------------------------------- sections


def section_ethereum(sc, rows):
    print("Ethereum")
    sec = "Ethereum"
    tx = eth("eth_getTransactionByHash", [ETH_THEFT_TX])
    rc = eth("eth_getTransactionReceipt", [ETH_THEFT_TX])
    check(sec, "Theft transaction succeeded in block 26461896, calling transferBatch on the Vault",
          int(rc["status"], 16) == 1 and int(rc["blockNumber"], 16) == ETH_THEFT_BLOCK
          and tx["to"].lower() == VAULT and tx["input"].startswith(SEL_TRANSFER_BATCH), ETH_THEFT_TX)
    w = words("0x" + tx["input"][10:])
    sig, nonce, k_times_g = w[0], int(w[1], 16), "0x" + w[2][24:]
    count = int(w[4], 16)
    transfers = [("0x" + w[5 + 3 * i][24:], "0x" + w[6 + 3 * i][24:], int(w[7 + 3 * i], 16)) for i in range(count)]
    expected = [("0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", RECEIVER, 520224339903097753695),
                (USDC, RECEIVER, 3249631410561), (USDT, RECEIVER, 758141332716)]
    check(sec, "Calldata transfers 520.224339903097753695 ETH, 3,249,631.410561 USDC and 758,141.332716 USDT to one address",
          transfers == expected, RECEIVER)

    before, after = ETH_THEFT_BLOCK - 1, ETH_THEFT_BLOCK
    bal = {b: (eth_balance(VAULT, b), erc20_balance(USDC, VAULT, b), erc20_balance(USDT, VAULT, b)) for b in (before, after)}
    check(sec, "Vault held exactly those amounts before the theft and zero after",
          bal[before] == (520224339903097753695, 3249631410561, 758141332716) and bal[after] == (0, 0, 0),
          f"blocks {before}/{after}")

    rotation_rc = eth("eth_getTransactionReceipt", [KEY_CHANGES[2]])
    log = next(l for l in rotation_rc["logs"] if l["topics"][0] == T_AGG_KEY_SET and l["address"].lower() == KEY_MANAGER)
    key_18_nov = words(log["data"])[2]
    rotation_time = eth_block_time(int(rotation_rc["blockNumber"], 16))
    check(sec, "Signing key at the theft block is the aggregate key set in the regular rotation of 18 Nov",
          agg_key(ETH_THEFT_BLOCK)[0] == key_18_nov,
          f"{KEY_CHANGES[2]} at {utc(rotation_time)}")
    check(sec, "The same key stayed active until the on-chain key change at block 26462408",
          agg_key(ETH_KEY_CHANGE_BLOCK - 1)[0] == key_18_nov and agg_key(ETH_KEY_CHANGE_BLOCK)[0] != key_18_nov,
          ETH_KEY_CHANGE_TX)
    used = [int(eth_call(KEY_MANAGER, SEL_NONCE_USED + f"{nonce:064x}", b), 16) for b in (before, after)]
    check(sec, "KeyManager accepted the theft nonce as unused, then marked it used (its only nonce rule)",
          used == [0, 1], f"nonce {nonce}")

    logs = sorted(get_logs(KEY_MANAGER, T_SIG_ACCEPTED, *SIG_SCAN), key=lambda l: (int(l["blockNumber"], 16), int(l["logIndex"], 16)))
    block_times = {}
    sigs = []
    for l in logs:
        lw = words(l["data"])
        b = int(l["blockNumber"], 16)
        if b not in block_times:
            block_times[b] = eth_block_time(b)
        sigs.append({"block": b, "time": block_times[b], "tx": l["transactionHash"], "s": lw[0], "nonce": int(lw[1], 16),
                     "kg": lw[2][24:], "theft": l["transactionHash"].lower() == ETH_THEFT_TX})
    theft = [s for s in sigs if s["theft"]]
    prior = [s for s in sigs if s["block"] < ETH_THEFT_BLOCK]
    later = [s for s in sigs if ETH_THEFT_BLOCK < s["block"] <= ETH_KEY_CHANGE_BLOCK]
    check(sec, f"Theft nonce has {len(str(nonce))} digits; the protocol counter stood at {prior[-1]['nonce']:,} "
               f"(block {prior[-1]['block']}, {utc(prior[-1]['time'])[11:]})",
          len(theft) == 1 and theft[0]["nonce"] == nonce and prior[-1]["nonce"] == 314568
          and all(s["nonce"] < 10**9 for s in sigs if not s["theft"]),
          f"{len(sigs)} SignatureAccepted events in blocks {SIG_SCAN[0]}-{SIG_SCAN[1]}")
    check(sec, f"After the theft the same key signed {len(later)} more vault calls up to and including the key change",
          len(later) == 63 and later[-1]["tx"].lower() == ETH_KEY_CHANGE_TX
          and later[0]["nonce"] == 314569 and later[-1]["nonce"] == 314658,
          f"{utc(later[0]['time'])[11:]} to {utc(later[-1]['time'])[11:]}")

    print("  checking every signature against the State Chain broadcast registry ...", flush=True)
    for s in sigs:
        out_id = bytes.fromhex(s["s"]) + bytes.fromhex(s["kg"])
        found, broadcast, center, span = requested_by_protocol(sc, "EthereumBroadcaster", out_id, s["time"], dense=s["theft"])
        s.update(requested=found, broadcast=broadcast)
        rows.append(["ethereum", s["tx"], s["block"], utc(s["time"]), f"nonce {s['nonce']}",
                     "yes" if found else "no", broadcast or "", f"{center} [{span[0]:+d}, {span[1]:+d}]"])
    check(sec, "Every protocol signature in the window is in the State Chain's broadcast registry",
          all(s["requested"] for s in sigs if not s["theft"]), f"{len(sigs) - 1} of {len(sigs) - 1}")
    check(sec, "The theft signature is not in the registry at any block from 60 min before to 30 min after inclusion",
          not theft[0]["requested"], "TransactionOutIdToBroadcastId, EthereumBroadcaster")

    gov = "0x" + words(eth_call(KEY_MANAGER, SEL_GOV_KEY, SUSPEND_BLOCK))[0][24:]
    src = eth("eth_getTransactionReceipt", [SUSPEND_TX])
    states = [int(eth_call(VAULT, SEL_SUSPENDED, b), 16) for b in (SUSPEND_BLOCK - 1, SUSPEND_BLOCK)]
    check(sec, f"Vault suspended at block {SUSPEND_BLOCK} ({utc(eth_block_time(SUSPEND_BLOCK))[11:]}) by the governance key",
          states == [0, 1] and int(src["status"], 16) == 1 and src["to"].lower() == gov.lower()
          and any(l["topics"][0] == T_SUSPENDED and l["address"].lower() == VAULT for l in src["logs"]), SUSPEND_TX)

    previous_new, stamps = None, []
    chain_ok = True
    for h in KEY_CHANGES:
        r = eth("eth_getTransactionReceipt", [h])
        lg = next(l for l in r["logs"] if l["topics"][0] == T_AGG_KEY_SET and l["address"].lower() == KEY_MANAGER)
        lw = words(lg["data"])
        chain_ok &= previous_new is None or lw[0] == previous_new
        previous_new = lw[2]
        stamps.append(eth_block_time(int(r["blockNumber"], 16)))
    gaps = [round((b - a) / 3600, 1) for a, b in zip(stamps, stamps[1:])]
    check(sec, f"Consecutive Ethereum key changes form one unbroken chain; intervals (h): {gaps}",
          chain_ok, f"{utc(stamps[0])} to {utc(stamps[-1])}")

    frc = eth("eth_getTransactionReceipt", [SENDER_FUNDING_TX])
    fblock = int(frc["blockNumber"], 16)
    withdrawal = [l for l in frc["logs"] if l["topics"][0] == T_TC_WITHDRAWAL and l["address"].lower() == TORNADO_POOLS[1]]
    check(sec, "The account that submitted the theft had no transactions before it and was funded "
               f"{eth_block_time(ETH_THEFT_BLOCK) - eth_block_time(fblock)} s earlier by a 1 ETH Tornado Cash withdrawal",
          int(eth("eth_getTransactionCount", [THEFT_SENDER, hex(ETH_THEFT_BLOCK - 1)]), 16) == 0
          and eth_balance(THEFT_SENDER, fblock - 1) == 0
          and len(withdrawal) == 1 and words(withdrawal[0]["data"])[0][24:] == THEFT_SENDER[2:]
          and int(eth_call(TORNADO_POOLS[1], SEL_DENOMINATION, fblock), 16) == 10**18, SENDER_FUNDING_TX)

    deposits, value = {p: 0 for p in TORNADO_POOLS}, 0
    for h in HOP_OUT_TXS:
        t = eth("eth_getTransactionByHash", [h])
        r = eth("eth_getTransactionReceipt", [h])
        assert t["from"].lower() == HOP and int(r["status"], 16) == 1
        value += int(t["value"], 16)
        for l in r["logs"]:
            if l["topics"][0] == T_TC_DEPOSIT and l["address"].lower() in deposits:
                deposits[l["address"].lower()] += 1
    denominations = [int(eth_call(p, SEL_DENOMINATION, ETH_THEFT_BLOCK), 16) // 10**18 for p in TORNADO_POOLS]
    check(sec, f"Within minutes, {value // 10**18:,} ETH went from an intermediate address into Tornado Cash as "
               f"{sum(deposits.values())} deposits ({deposits[TORNADO_POOLS[0]]} x {denominations[0]} ETH, "
               f"{deposits[TORNADO_POOLS[1]]} x {denominations[1]} ETH)",
          value == 2909 * 10**18 and deposits[TORNADO_POOLS[0]] == 29 and deposits[TORNADO_POOLS[1]] == 9
          and denominations == [100, 1] and eth_balance(HOP, ETH_THEFT_BLOCK) == 0, HOP)
    return sigs


def btc_fee_rate(tx):
    return tx["fee"] / (tx["weight"] / 4)


def section_bitcoin(sc, rows):
    print("Bitcoin")
    sec = "Bitcoin"
    thefts = {h: http_json(f"/tx/{h}") for h in BTC_THEFTS}
    for h, (dest, amount) in BTC_THEFTS.items():
        t = thefts[h]
        ok = all(i["prevout"]["scriptpubkey_address"] == BTC_VAULT and len(i["witness"]) == 1
                 and len(i["witness"][0]) == 128 for i in t["vin"])
        ok &= [(o["scriptpubkey_address"], o["value"]) for o in t["vout"]] == [(dest, amount)]
        check(sec, f"Theft {h[:8]}: {len(t['vin'])} vault inputs (Taproot key-path signatures) -> {amount / 1e8:.8f} BTC "
                   f"to one address, block {t['status']['block_height']}, {utc(t['status']['block_time'])[11:]}, "
                   f"{btc_fee_rate(t):.1f} sat/vB", ok, h)

    t1_height = thefts[BTC_THEFT_1]["status"]["block_height"]
    parents = []
    for i in thefts[BTC_THEFT_2]["vin"]:
        p = http_json(f"/tx/{i['txid']}")
        spends_vault = any(x["prevout"]["scriptpubkey_address"] == BTC_VAULT for x in p["vin"])
        returns = p["vout"][i["vout"]]["scriptpubkey_address"] == BTC_VAULT
        pays_out = any(o["scriptpubkey_address"] != BTC_VAULT for o in p["vout"])
        parents.append((p, spends_vault and returns and pays_out and p["status"]["block_height"] > t1_height))
    listed = ", ".join(p["txid"][:8] + " " + utc(p["status"]["block_time"])[11:] for p, _ in parents)
    check(sec, "Every input of the second theft is change that a vault-signed payout returned to the compromised "
               f"address after the first theft: {listed}", all(ok for _, ok in parents), BTC_THEFT_2)

    start, end = ts_of(BTC_WINDOW[0]), ts_of(BTC_WINDOW[1])
    history, last = [], None
    while True:
        page = http_json(f"/address/{BTC_VAULT}/txs/chain" + (f"/{last}" if last else ""))
        if not page:
            break
        history += page
        last = page[-1]["txid"]
        if page[-1]["status"]["block_time"] < start:
            break
    window = sorted((t for t in history if start <= t["status"]["block_time"] <= end),
                    key=lambda t: (t["status"]["block_height"], t["txid"]))
    print(f"  checking {len(window)} vault transactions against the State Chain broadcast registry ...", flush=True)
    results = {}
    for t in window:
        theft = t["txid"] in BTC_THEFTS
        found, broadcast, center, span = requested_by_protocol(
            sc, "BitcoinBroadcaster", bytes.fromhex(t["txid"])[::-1], t["status"]["block_time"], dense=theft)
        results[t["txid"]] = found
        out = sum(i["prevout"]["value"] for i in t["vin"] if i["prevout"]["scriptpubkey_address"] == BTC_VAULT)
        back = sum(o["value"] for o in t["vout"] if o.get("scriptpubkey_address") == BTC_VAULT)
        rows.append(["bitcoin", t["txid"], t["status"]["block_height"], utc(t["status"]["block_time"]),
                     f"{btc_fee_rate(t):.1f} sat/vB; vault -{out / 1e8:.8f} +{back / 1e8:.8f}",
                     "yes" if found else "no", broadcast or "", f"{center} [{span[0]:+d}, {span[1]:+d}]"])
    protocol = [t for t in window if t["txid"] not in BTC_THEFTS]
    check(sec, f"All {len(protocol)} other vault transactions between 06:00 and 12:00 are in the State Chain's broadcast registry",
          all(results[t["txid"]] for t in protocol), "TransactionOutIdToBroadcastId, BitcoinBroadcaster")
    check(sec, "Neither theft is in the registry at any block from 60 min before to 30 min after inclusion",
          not any(results[h] for h in BTC_THEFTS))
    check(sec, "The three payouts that refilled the address are protocol broadcasts",
          all(results[p[0]["txid"]] for p in parents))
    rates = [btc_fee_rate(t) for t in protocol]
    check(sec, f"Fee rates: protocol {min(rates):.1f}-{max(rates):.1f} sat/vB in that window; thefts "
               f"{btc_fee_rate(thefts[BTC_THEFT_1]):.1f} and {btc_fee_rate(thefts[BTC_THEFT_2]):.1f}",
          max(rates) < min(btc_fee_rate(t) for t in thefts.values()))
    unmoved = {}
    for a, amount in BTC_HOLDINGS.items():
        s = http_json(f"/address/{a}")
        unmoved[a] = s["chain_stats"]["spent_txo_count"] == 0 and s["mempool_stats"]["tx_count"] == 0 \
            and s["chain_stats"]["funded_txo_sum"] >= amount
    check(sec, "Stolen BTC has not moved from the two holding addresses (as of this run)", all(unmoved.values()),
          ", ".join(BTC_HOLDINGS))
    return window


def section_state_chain(sc):
    print("Chainflip State Chain")
    sec = "State Chain"
    acc = ss58_decode(ATTACKER)
    roles_key = "0x" + twox128("AccountRoles") + twox128("AccountRoles") + acc.hex()
    peer_key = "0x" + twox128("Validator") + twox128("AccountPeerMapping") + blake2_128concat(acc)

    rc = eth("eth_getTransactionReceipt", [FUNDING_TX])
    funded = next(l for l in rc["logs"] if l["topics"][0] == T_FUNDED and l["address"].lower() == GATEWAY)
    funded_time = eth_block_time(int(rc["blockNumber"], 16))
    amount = int(words(funded["data"])[0], 16)
    check(sec, f"Account funded with {amount // 10**18:,} FLIP through the StateChainGateway at {utc(funded_time)}",
          funded["topics"][1][2:] == acc.hex() and amount == 20500 * 10**18, FUNDING_TX)

    reg = sc.first_block(15776100, 15776241, lambda n: sc.storage(roles_key, n) == "0x01")
    peer = sc.first_block(15776100, 15776300, lambda n: sc.storage(peer_key, n) is not None)
    gone = sc.first_block(15790000, 15800000, lambda n: sc.storage(peer_key, n) is None)
    role_gone = sc.storage(roles_key, gone) is None and sc.storage(roles_key, gone - 1) == "0x01"
    t_reg, t_peer, t_gone = sc.block_time(reg), sc.block_time(peer), sc.block_time(gone)
    check(sec, f"Role set to Validator at {utc(t_reg)} (block {reg}), {t_reg - funded_time:.0f} s after funding",
          utc(t_reg).endswith("11:00:18") and round(t_reg - funded_time) == 79)
    check(sec, f"Peer identity registered at {utc(t_peer)} (block {peer})", utc(t_peer).endswith("11:07:06"))
    check(sec, f"Peer mapping and Validator role removed at {utc(t_gone)} (block {gone})",
          role_gone and utc(t_gone).endswith("12:37:18"))

    authorities = {}
    for epoch in (500, 501):
        raw = sc.storage("0x" + twox128("Validator") + twox128("HistoricalAuthorities") + twox64concat(struct.pack("<I", epoch)), 15800000)
        b = bytes.fromhex(raw[2:])
        n, i = scale_compact(b)
        authorities[epoch] = [b[i + 32 * k:i + 32 * k + 32] for k in range(n)]
    n500 = len(authorities[500])
    check(sec, f"Epoch 500 (the theft) had {n500} authorities; signing threshold (2n-1)/3+1 = {(2 * n500 - 1) // 3 + 1}",
          n500 == 150 and (2 * n500 - 1) // 3 + 1 == 100, "utilities/src/lib.rs threshold_from_share_count")
    check(sec, "The account was never an authority (epochs 500, 501) and the protocol never assigned it key shares",
          all(acc not in a for a in authorities.values())
          and sc.call("cf_account_info_v2", 15790000, ATTACKER)["keyholder_epochs"] == [])

    starts = {}
    for epoch, probe in ((500, 15787564), (501, 15789364), (502, 15805559), (503, 15822959)):
        assert sc.call("cf_current_epoch", probe) == epoch
        b = sc.call("cf_current_epoch_started_at", probe)
        starts[epoch] = (b, sc.block_time(b))
    check(sec, f"Forced rotation: epoch 501 began {utc(starts[501][1])}, while the account was still a registered peer "
               f"for another {(t_gone - starts[501][1]) / 3600:.2f} h",
          utc(starts[501][1]).endswith("08:21:48") and starts[501][1] < t_gone, f"block {starts[501][0]}")
    check(sec, f"Second forced rotation: epoch 502 began {utc(starts[502][1])}", utc(starts[502][1]).endswith("11:24:48"),
          f"block {starts[502][0]}")
    change = sc.first_block(15805559, 15822959, lambda n: sc.call("cf_epoch_duration", n) == 2400)
    before = sc.call("cf_epoch_duration", change - 1)
    check(sec, f"EpochDuration changed from {before} to 2400 blocks (72 h to 4 h at 6 s per block) at "
               f"{utc(sc.block_time(change))}; epoch 503 began {utc(starts[503][1])}",
          before == 43200, f"block {change}")
    paused = sc.first_block(starts[501][0], starts[501][0] + 300,
                            lambda n: not sc.call("cf_safe_mode_statuses", n)["swapping"]["swaps_enabled"])
    check(sec, f"Safe mode: swaps, deposits and withdrawals disabled at {utc(sc.block_time(paused))}",
          not any(sc.call("cf_safe_mode_statuses", paused)["swapping"][k] for k in ("swaps_enabled", "deposit_enabled",
                                                                                     "withdrawals_enabled")),
          f"block {paused}")


def write_reports(rows):
    os.makedirs("results", exist_ok=True)
    with open("results/signatures.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["chain", "transaction", "block", "time_utc", "detail", "requested_by_state_chain",
                    "broadcast_id", "state_chain_blocks_checked"])
        w.writerows(rows)
    failed = [c for c in checks if not c[2]]
    md = ["# Verification results", "",
          "Generated by `verify.py`. Every line is recomputed from public chain data on each run.", "",
          f"{len(checks) - len(failed)} of {len(checks)} checks pass.", ""]
    for sec in ("Ethereum", "Bitcoin", "State Chain"):
        md += [f"## {sec}", "", "| | Check | Evidence |", "|---|---|---|"]
        md += [f"| {'PASS' if ok else 'FAIL'} | {text} | {ev} |" for s, text, ok, ev in checks if s == sec]
        md.append("")
    md += ["Per-transaction lookup in the State Chain broadcast registry: [signatures.csv](signatures.csv).", ""]
    with open("results/verification.md", "w", encoding="utf-8") as f:
        f.write("\n".join(md))
    print(f"\n{len(checks) - len(failed)}/{len(checks)} checks pass; wrote results/verification.md and results/signatures.csv")
    return 1 if failed else 0


def main():
    if not ETH_RPC:
        sys.exit("Set ETH_RPC_URL to an Ethereum mainnet RPC with archive state and eth_getLogs.")
    print("Indexing State Chain blocks ...", flush=True)
    sc = StateChain()
    rows = []
    section_ethereum(sc, rows)
    section_bitcoin(sc, rows)
    section_state_chain(sc)
    return write_reports(rows)


if __name__ == "__main__":
    sys.exit(main())
