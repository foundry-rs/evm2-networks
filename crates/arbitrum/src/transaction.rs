//! Arbitrum transaction envelope and Nitro transaction types.

use crate::ARBITRUM_ONE_CHAIN_ID;
use alloy_consensus::{
    EthereumTxEnvelope, Transaction, TxEip1559, TxEip4844, transaction::RlpEcdsaEncodableTx,
};
use alloy_eips::eip2718::{Encodable2718, Typed2718};
use alloy_primitives::{Bytes, U256, keccak256};
use alloy_rlp::Encodable;
use evm2::ethereum::TxEnvelope;

/// Nitro `ArbitrumDepositTx` type: an ETH deposit from L1.
pub const ARBITRUM_DEPOSIT_TX_TYPE: u8 = 0x64;
/// Nitro `ArbitrumUnsignedTx` type: an L1-to-L2 message from an EOA.
pub const ARBITRUM_UNSIGNED_TX_TYPE: u8 = 0x65;
/// Nitro `ArbitrumContractTx` type: an L1-to-L2 message from a contract.
pub const ARBITRUM_CONTRACT_TX_TYPE: u8 = 0x66;
/// Nitro `ArbitrumRetryTx` type: a retryable ticket redeem.
pub const ARBITRUM_RETRY_TX_TYPE: u8 = 0x68;
/// Nitro `ArbitrumSubmitRetryableTx` type: a retryable ticket submission.
pub const ARBITRUM_SUBMIT_RETRYABLE_TX_TYPE: u8 = 0x69;
/// Nitro `ArbitrumInternalTx` type: an ArbOS block-level update (`startBlock` at the start of
/// every block, and batch posting reports).
pub const ARBITRUM_INTERNAL_TX_TYPE: u8 = 0x6a;
/// Nitro `ArbitrumLegacyTx` type: a transaction imported from Arbitrum Classic.
pub const ARBITRUM_LEGACY_TX_TYPE: u8 = 0x78;

/// Returns whether `ty` is one of Nitro's Arbitrum-specific transaction types.
///
/// They are produced by ArbOS from L1 messages and block-level updates rather than signed by
/// users, and [`arbitrum_tx_registry`](crate::arbitrum_tx_registry) does not execute them.
pub const fn is_arbitrum_tx_type(ty: u8) -> bool {
    matches!(
        ty,
        ARBITRUM_DEPOSIT_TX_TYPE
            | ARBITRUM_UNSIGNED_TX_TYPE
            | ARBITRUM_CONTRACT_TX_TYPE
            | ARBITRUM_RETRY_TX_TYPE
            | ARBITRUM_SUBMIT_RETRYABLE_TX_TYPE
            | ARBITRUM_INTERNAL_TX_TYPE
            | ARBITRUM_LEGACY_TX_TYPE
    )
}

/// Arbitrum transaction: a signed Ethereum transaction and the L1 poster gas it is charged.
///
/// Nitro charges the cost of posting a sequenced transaction's calldata to L1 as extra gas before
/// execution, the "poster gas". It derives it from the brotli-compressed size of the signed
/// transaction and ArbOS's L1 price estimate, and reports it as the receipt's `gasUsedForL1`.
/// Converting a signed envelope retains its encoding. Unsigned transactions have no poster cost
/// unless marked for gas estimation with [`Self::set_estimate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArbTxEnvelope {
    /// The Ethereum transaction.
    pub tx: TxEnvelope,
    /// Receipt override for replay. This does not replace accounting for the calldata units.
    pub poster_gas: Option<u64>,
    /// Original signed EIP-2718 bytes, including the signature that evm2 strips.
    pub encoded: Bytes,
    /// An `eth_call` does not hold back gas above the ArbOS transaction cap.
    pub eth_call: bool,
    /// Charge Nitro's padded poster cost for an unsigned gas estimate.
    pub estimate: bool,
}

impl ArbTxEnvelope {
    /// Switches an RPC call to gas estimation, including the ArbOS gas cap.
    pub fn set_estimate(&mut self) {
        self.eth_call = false;
        self.estimate = true;
    }

    /// Nitro's `makeFakeTxForMessage`. The gas limit must not vary between estimation probes.
    pub(crate) fn estimate_encoding(&self, drop_tip: bool) -> Vec<u8> {
        let tx = &self.tx;
        let fee = tx.max_fee_per_gas();
        let tip = if drop_tip { 0 } else { tx.max_priority_fee_per_gas().unwrap_or(fee) };
        let fake = TxEip1559 {
            chain_id: 0,
            nonce: match tx.nonce() {
                0 => U256::from_be_slice(&keccak256("Nonce")[..8]).to(),
                nonce => nonce,
            },
            max_priority_fee_per_gas: if tip == 0 {
                U256::from_be_slice(&keccak256("GasTipCap")[..4]).to()
            } else {
                tip
            },
            max_fee_per_gas: if fee == 0 {
                U256::from_be_slice(&keccak256("GasFeeCap")[..4]).to()
            } else {
                fee
            },
            gas_limit: U256::from_be_slice(&keccak256("Gas")[..4]).to(),
            to: tx.kind(),
            value: tx.value(),
            input: tx.input().clone(),
            access_list: tx.access_list().cloned().unwrap_or_default(),
        };
        // Nitro uses a full integer V, not the single parity bit allowed by a real signature.
        let v = ARBITRUM_ONE_CHAIN_ID * 3;
        let r: U256 = keccak256("R").into();
        let s: U256 = keccak256("S").into();
        let mut header = fake.rlp_header();
        header.payload_length += v.length() + r.length() + s.length();
        let mut out = Vec::with_capacity(1 + header.length_with_payload());
        out.push(fake.ty());
        header.encode(&mut out);
        fake.rlp_encode_fields(&mut out);
        v.encode(&mut out);
        r.encode(&mut out);
        s.encode(&mut out);
        out
    }
}

impl From<TxEnvelope> for ArbTxEnvelope {
    fn from(tx: TxEnvelope) -> Self {
        Self { tx, poster_gas: None, encoded: Bytes::new(), eth_call: false, estimate: false }
    }
}

impl From<EthereumTxEnvelope<TxEip4844>> for ArbTxEnvelope {
    fn from(tx: EthereumTxEnvelope<TxEip4844>) -> Self {
        Self { encoded: tx.encoded_2718().into(), ..TxEnvelope::from(tx).into() }
    }
}

impl Typed2718 for ArbTxEnvelope {
    fn ty(&self) -> u8 {
        self.tx.ty()
    }
}
