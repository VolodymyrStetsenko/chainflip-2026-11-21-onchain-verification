# Chainflip vault theft, 21 November 2026: on-chain verification

[![verify](https://github.com/VolodymyrStetsenko/chainflip-2026-11-21-onchain-verification/actions/workflows/verify.yml/badge.svg)](https://github.com/VolodymyrStetsenko/chainflip-2026-11-21-onchain-verification/actions/workflows/verify.yml)

Read-only verification of the public record of the theft from Chainflip's Bitcoin and Ethereum vaults: Ethereum,
Bitcoin and the Chainflip State Chain. The script recomputes every fact below from chain data and checks it.
It writes [results/verification.md](results/verification.md) (32 checks) and
[results/signatures.csv](results/signatures.csv) (every signature near the theft and whether the protocol
requested it).

The narrative of the incident is Chainflip's [Incident Report, Part 1][report]. This repository verifies the
parts that are observable and adds three that the report does not walk through.

## Scope

| | |
|---|---|
| **Confirmed on-chain** | Everything marked *confirmed* in [decision-to-signature-to-funds.md](decision-to-signature-to-funds.md). Recomputed by `verify.py` on every run. |
| **From the report only** | Initial access, code execution on validator machines, extraction of key shares, alerting and patch timeline. Not observable on-chain. |
| **Hypothesis** | Marked as such. In particular: the exploit path (Chainflip: "not yet fully confirmed"), and whether the epoch 501 shares were exposed. |
| **Not done** | No exploit was reproduced and no validator software was tested. The networking library is not named here; Chainflip has not named it. No attribution. |

Part 2 of the report may revise the account of initial access. The on-chain facts here do not depend on it.

## Findings

**1. The protocol never requested the theft signatures.**
The State Chain keeps a broadcast registry (`TransactionOutIdToBroadcastId`): each transaction the protocol
signs is entered when its threshold signature is ready and removed after the transaction is witnessed. In the
window around the thefts:

- Ethereum: 114 of 114 protocol signatures are in the registry. The theft signature (s, k·G) is absent at every
  State Chain block from 60 minutes before to 30 minutes after its inclusion.
- Bitcoin: 48 of 48 protocol spends from the vault address between 06:00 and 12:00 are in the registry. Both
  thefts are absent.

The Ethereum theft carried a valid Schnorr signature under the live aggregate key and the nonce
190262553000735942938746936035352881278; the protocol counter stood at 314,568. `KeyManager._consumeKeyNonce`
checks signature validity and nonce reuse only, so it accepted it. The authorization existed on the State Chain;
the vault could not see it.

**2. Rotation changed the key, not the coins.**
After the first Bitcoin theft (06:41:01), three protocol payouts returned their change to the compromised
address (07:13:44, 07:45:23, 09:00:44; the last confirmed after the forced rotation completed at 08:21:48).
At 11:24:18 the old key spent exactly those three outputs: 10.48288011 BTC. On Ethereum, the same key signed 63
further protocol calls before the on-chain key change at 08:53:35.

**3. The first new key was generated inside the exposure window.**
Epoch 501 began at 08:21:48. The attacker's account remained a registered peer, with its Validator role, until
12:37:18; the patch shipped at 17:06 (report). That is a 4 h 16 min window in which the new shares existed on
machines that, per the report, accepted the account's connections. This is a window, not evidence of a second
compromise. A second rotation followed on 22 November after most validators had patched.

Also confirmed:
- Theft fee rates were 30.1 and 20.0 sat/vB; every protocol spend between 06:00 and 12:00 paid 1.2–5.0.
- The account registered as a validator 79 s after a 20,500 FLIP funding, never joined the authority set and was
  never assigned key shares. Epoch 500 had 150 authorities; the signing threshold is 100.
- `EpochDuration` changed from 43,200 to 2,400 blocks (72 h → 4 h) on 23 November at 16:35:12 UTC.

## Reproduce

```bash
git clone https://github.com/VolodymyrStetsenko/chainflip-2026-11-21-onchain-verification
cd chainflip-2026-11-21-onchain-verification
ETH_RPC_URL=https://rpc.mevblocker.io python3 verify.py
```

Python 3.8+ only, no packages. Runtime is a few minutes, dominated by State Chain lookups.

| Variable | Default | Needs |
|---|---|---|
| `ETH_RPC_URL` | none | Ethereum mainnet: archive state (`eth_call` at past blocks) and `eth_getLogs`. The public endpoint above worked on 26 Nov 2026; any archive provider works |
| `LOG_RANGE` | `10` | Block range per `eth_getLogs` call (10 fits free tiers) |
| `BTC_API` | `https://mempool.space/api` | Esplora-compatible API, e.g. `https://blockstream.info/api` |
| `CF_RPC` | `https://mainnet-rpc.chainflip.io` | Chainflip State Chain RPC with archive state |

The script exits with status 1 if any check fails. The last check (stolen BTC unmoved) reflects the time of the
run.

## Method

- **Registry lookup.** Storage key: `twox128(pallet) ‖ twox128("TransactionOutIdToBroadcastId") ‖ twox64concat(id)`.
  Ethereum id: the signature's `s` (32 bytes) followed by `kTimesGAddress` (20 bytes), as emitted in
  `SignatureAccepted`. Bitcoin id: the txid in internal byte order. Protocol transactions are checked from 60
  blocks before to 120 blocks after inclusion (6 s blocks); thefts at every block from 600 before to 300 after.
- **Signing key.** `getAggregateKey()` at the theft block equals the new key in the `AggKeySetByAggKey` event of
  the regular rotation on 18 November, and stays unchanged until block 26462408. Consecutive key changes are
  checked as an unbroken chain (each old key equals the previous new key).
- **Nonce.** All `SignatureAccepted` events in blocks 26461640–26462420; `isNonceUsedByAggKey` before and after
  the theft block.
- **Bitcoin.** Inputs, witnesses, outputs and fee rates from Esplora; parent transactions of the second theft;
  every vault-address transaction between 06:00 and 12:00 on 21 November.
- **State Chain.** Account role, peer mapping, authority sets, epoch starts, `EpochDuration` and safe-mode
  status read at historical blocks; transition blocks found by bisection.
- **Threshold.** `(2n − 1) / 3 + 1` from `threshold_from_share_count` in `utilities/src/lib.rs` of
  [chainflip-backend](https://github.com/chainflip-io/chainflip-backend).

## Addresses

| | |
|---|---|
| Ethereum Vault | `0xF5e10380213880111522dd0efD3dbb45b9f62Bcc` |
| Ethereum KeyManager | `0xcd351d3626Dc244730796A3168D315168eBf08Be` |
| Bitcoin vault (epoch 500) | `bc1pypc0kf38v59qhkf0h4nnhxqtn7yjxukpaakasge76azn6hnzrvusyssp94` |
| Attacker validator account | `cFMH2YX722cFGNemZ5tbZnq7XvYZ3xWyTRdLrW1cLgyrJtEKe` |

## Sources

- Chainflip, [Incident Report: Bitcoin and Ethereum Vault Exploit (Part 1)][report], 23 November 2026
- Chainflip KeyManager source, verified on [Sourcify](https://repo.sourcify.dev/1/0xcd351d3626Dc244730796A3168D315168eBf08Be)
- [chainflip-backend](https://github.com/chainflip-io/chainflip-backend), `state-chain/pallets/cf-broadcast`

Independent analysis, not affiliated with Chainflip. Author: Volodymyr Stetsenko.

## License

[MIT](LICENSE)

[report]: https://chainflip.io/blog/incident-report-vault-exploit-21-november-2026-part-1
