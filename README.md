# AGENTROPOLIS-SOVEREIGN54

Chain-agnostic sovereign artifact preservation, portable agent recovery and cryptographic verification for the AGENTROPOLIS Intelligence Grid.

**P0: review-only. Production HOLD.** Governance authority: [AGENTROPOLIS-SOVEREIGNTY](https://github.com/AGENTROPOLIS-CITY-OF-AGENTS/AGENTROPOLIS-SOVEREIGNTY). Live identity and authorization remain with ENTITY54.

## Reproduce
Python 3.10+ with cryptography from requirements.txt already installed for offline operation.

```sh
python -m unittest discover -s tests -v
python demo.py
python sovereign54.py manifest.json trusted-public.pem recovered replica-a replica-b
```

The last command requires operator-provided inputs. The demo generates synthetic fixtures and temporary signing keys. No private keys are bundled.

## Protocol
SHA-256 content-addressed 1 MiB chunks, signed canonical JSON manifests, Ed25519 external trust roots, local replica failover and full-file verification. Chain identifiers and storage locators do not enter artifact identity. Recovered files remain inert. Receipts are unsigned local observations, not APEX54 attestations.

Use only trusted operator-controlled directories without concurrent writers. P0 permits flat portable filenames, at most 64 files and 64 MiB total. Classification is an operator assertion, not a privacy or rights scanner. Never archive confidential memory, credentials or private keys.

## Roadmap
P1: signed receipts, ENTITY54 key rotation and revocation, durable replay protection, independent authority validation, schema interoperability, Windows/WSL and hostile filesystem testing.
P2: independent storage adapters and outage drills.
P3: testnet commitment verification.
P4: cross-network recovery.
P5: explicit production admission.

Bitcoin, XRPL, EVM, Solana, Arc, Hedera, Stellar, IPFS, Arweave and Filecoin adapters are proposed only. No chain calls, inference, payments or deployment implemented.

Proof of Agency remains pending. Recovery does not confer authority. APEX54, WikiVault, ATG/ATRALITH, COMPUTE54, QUANTIZATION54, PAYRAIL, POSTAL54, ONTOLOGY54 and MEOEQ/STEM54 integrations are proposed, not verified contracts.

## Local validation
18/18 regression tests passed in the local Linux review environment. Four synthetic artifacts totaling 2,100,092 bytes were recovered after deletion of the original store. Remote branch validation and CI remain separate gates.
