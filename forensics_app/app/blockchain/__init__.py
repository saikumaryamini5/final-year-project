"""
app/blockchain/__init__.py
Blockchain / Cryptographic Ledger package.

Phase 2: Local hash-linked ledger.
Phase 3 (planned): Hyperledger Fabric integration — swap persistence layer here.
"""
from app.blockchain.ledger import LedgerBlock, CryptoLedger, VerificationResult

__all__ = ["LedgerBlock", "CryptoLedger", "VerificationResult"]
