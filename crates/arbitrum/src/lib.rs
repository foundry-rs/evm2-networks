//! evm2 execution type family for Arbitrum Nitro.
//!
//! A port of Nitro's execution rules for signed Ethereum transactions onto evm2:
//!
//! - [`ArbOsVersion`]s, Nitro's hardfork identifiers, mapped onto the evm2 [`SpecId`](evm2::SpecId)
//!   they inherit, and the known chains running Nitro, by chain ID ([`is_arbitrum_chain`]).
//! - Block metadata ([`ArbHeaderInfo`]) decoded from the header's `mixHash`: the L1 block number
//!   and the ArbOS version.
//! - Opcode overlays ([`ArbConfig`]): `NUMBER` and `BLOCKHASH` use L1 blocks, `GASPRICE` returns
//!   the price paid, `BLOBBASEFEE` fails, and Stylus programs abort the transaction.
//! - Runtime limits ([`arbitrum_version`]): no EIP-7825 transaction gas limit cap, since ArbOS caps
//!   execution gas itself.
//! - Gas charging and fee settlement ([`ArbHandlerHooks`]): the L1 poster gas
//!   ([`ArbTxEnvelope::poster_gas`]) charged before execution and excluded from refunds, the ArbOS
//!   gas cap, dropped tips, the opt-in EIP-7623 calldata floor, the network, infrastructure and
//!   poster fee distribution, and the L2 gas backlog.
//! - Precompile sets per ArbOS version ([`arbitrum_precompiles`]), with `ArbSys`, `ArbInfo` and the
//!   `ArbGasInfo` getters ported. The ArbOS state they read and settlement updates is kept in the
//!   storage of [`ARBOS_STATE_ADDRESS`], so it is read from the chain state ([`state`]).
//!
//! Callers replaying a block read the ArbOS version and the L1 block number from the header
//! ([`ArbHeaderInfo::from_mix_hash`]), set the block environment with `prevrandao` 1 and no blob
//! base fee, and set the L2 parent hash to advance L1 history. Signed envelopes retain the bytes
//! used for Brotli pricing. A receipt's `gasUsedForL1` can override the calculated gas. Nitro
//! blocks carry no parent beacon block root, even from Cancun. For unsigned gas estimates, use
//! [`ArbTxEnvelope::set_estimate`] to charge Nitro's padded poster cost.
//!
//! Not covered:
//!
//! - Nitro's own transaction types ([`is_arbitrum_tx_type`]): deposits, L1-to-L2 messages,
//!   retryable tickets and redeems, and the internal transactions starting each block and reporting
//!   batches. Block execution applies them; RPC block decoding needs to accept them.
//! - Stylus (WASM) programs, which abort the transaction with
//!   [`StylusUnsupported`](instructions::StylusUnsupported). Deploying Stylus code fails under
//!   EIP-3541 as in plain Ethereum.
//! - Configured multi-dimensional resource backlogs. The ArbOS 60 refund uses Nitro's fallback
//!   state base fee. Replaying it requires state with the block's price update applied.
//! - The ArbOS precompiles other than `ArbSys`, `ArbInfo` and `ArbGasInfo`, the `ArbSys` methods
//!   sending L2-to-L1 messages, and `ArbSys.myCallersAddressWithoutAliasing` called below the
//!   top-level frame, which abort the transaction with [`ArbOsPrecompileUnsupported`].
//! - Nitro's hardcoded list of reverted transactions and the block-level system calls (EIP-4788,
//!   EIP-2935), which belong to block execution.

extern crate alloc;

mod chain;
pub use chain::*;

mod config;
pub use config::{
    ArbBlockEnv, ArbBlockEnvExt, ArbConfig, ArbConfigSelector, ArbEvm, ArbEvmExt, ArbEvmTypes,
    ArbTxResultExt, arbitrum_opcode_config, arbitrum_version,
};

mod factory;
pub use factory::ArbEvmFactory;

mod handler;
pub use handler::*;

pub mod instructions;

mod precompiles;
pub use precompiles::*;

mod spec;
pub use spec::*;

pub mod state;

mod transaction;
pub use transaction::*;

#[cfg(test)]
mod tests;
