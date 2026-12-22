//! Arbitrum opcode overlays.
//!
//! Port of Nitro's changes to the inherited instruction set:
//!
//! - `NUMBER` returns the L1 block number, and `BLOCKHASH` returns the hashes of the 256 L1 blocks
//!   before it, which ArbOS records in its state (`TxProcessor.L1BlockNumber` and `L1BlockHash`).
//! - `GASPRICE` returns the price the transaction pays from ArbOS 3, which is the base fee when the
//!   tip is dropped (`TxProcessor.GasPriceOp`).
//! - `BLOBBASEFEE` fails: Arbitrum has no blobs.
//! - Code with a Stylus program prefix runs on Nitro's WASM runtime from ArbOS 30. evm2 has no WASM
//!   runtime, so executing a Stylus program aborts the transaction with [`StylusUnsupported`]
//!   instead of diverging silently.

use crate::{ArbEvm, ArbEvmTypes, ArbOsVersion, state::ArbOsStorage};
use alloy_primitives::{U256, hex};
use core::{error::Error, fmt};
use evm2::{
    AnyError, DatabaseError, ExecutionError, HostError,
    interpreter::{InstrStop, Word},
};
use evm2_macros::instruction;

/// Prefix of classic Stylus programs.
pub const STYLUS_PROGRAM_PREFIX: [u8; 3] = hex!("eff000");

/// Prefix of Stylus root programs, deployable from ArbOS 60.
pub const STYLUS_ROOT_PROGRAM_PREFIX: [u8; 3] = hex!("eff002");

/// Error aborting a transaction that executes a Stylus (WASM) program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StylusUnsupported;

impl fmt::Display for StylusUnsupported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Stylus programs are not supported")
    }
}

impl Error for StylusUnsupported {}

/// An in-range `BLOCKHASH` request not covered by the stored L1 history.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StaleL1BlockHistory {
    /// Current header's L1 number.
    pub current: u64,
    /// ArbOS history cursor.
    pub stored: u64,
}

impl fmt::Display for StaleL1BlockHistory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "stale L1 BLOCKHASH history (header {}, stored {}); \
             call ArbEvmFactory::prepare_l1_block_history before replay",
            self.current, self.stored
        )
    }
}

impl Error for StaleL1BlockHistory {}

/// Returns whether `code` is a Stylus program Nitro would run on its WASM runtime.
///
/// Port of `state.IsStylusDeployableProgramPrefix`.
pub fn is_stylus_program(code: &[u8], version: ArbOsVersion) -> bool {
    if !version.enables(ArbOsVersion::V30) || code.len() <= STYLUS_PROGRAM_PREFIX.len() {
        return false;
    }
    code.starts_with(&STYLUS_PROGRAM_PREFIX)
        || (version.enables(ArbOsVersion::V60) && code.starts_with(&STYLUS_ROOT_PROGRAM_PREFIX))
}

/// `NUMBER`: the L1 block number.
#[instruction(EvmTypes = ArbEvmTypes)]
pub fn l1_block_number(cx: _) -> Result<out> {
    let number = current_l1_block_number(cx.state.host()).map_err(|error| cx.state.fail(error))?;
    *out = U256::from(number);
}

/// `BLOCKHASH`: the hash of one of the 256 L1 blocks before the current one.
#[instruction(EvmTypes = ArbEvmTypes)]
pub fn l1_blockhash(cx: _, [number]: [Word]) -> Result<out> {
    *out = read_l1_blockhash(cx.state.host(), *number).map_err(|error| cx.state.fail(error))?;
}

fn read_l1_blockhash(host: &mut ArbEvm<'_>, number: Word) -> Result<Word, HostError> {
    let Ok(number) = u64::try_from(number) else { return Ok(Word::ZERO) };
    let current = current_l1_block_number(host)?;
    let in_history = |cursor: u64| number < cursor && cursor - number <= 256;
    if !in_history(current) {
        return Ok(Word::ZERO);
    }
    if host.block().ext.l1_block_number.is_some() {
        let stored = ArbOsStorage::BLOCKHASHES.get(host.state_mut(), 0)?.saturating_to();
        if !in_history(stored) {
            let error = AnyError::new(StaleL1BlockHistory { current, stored });
            return Err(HostError::Execution(ExecutionError::Fatal(error)));
        }
    }
    Ok(ArbOsStorage::BLOCKHASHES.get(host.state_mut(), 1 + number % 256)?)
}

/// Returns the L1 block number from the block environment, or else from the ArbOS state.
fn current_l1_block_number(host: &mut ArbEvm<'_>) -> Result<u64, DatabaseError> {
    match host.block().ext.l1_block_number {
        Some(number) => Ok(number),
        None => ArbOsStorage::BLOCKHASHES.get(host.state_mut(), 0).map(|n| n.saturating_to()),
    }
}

/// `GASPRICE`: the gas price the transaction pays from ArbOS 3, and its effective gas price
/// before.
#[instruction(EvmTypes = ArbEvmTypes)]
pub fn paid_gasprice(cx: _) -> out {
    let host = cx.state.host();
    *out = if host.config_spec_id().enables(ArbOsVersion::V3) {
        host.ext().paid_gas_price
    } else {
        host.tx_env().gas_price
    };
}

/// `BLOBBASEFEE`: not supported on Arbitrum. Nitro fails the opcode, which consumes all gas.
#[instruction(EvmTypes = ArbEvmTypes)]
pub fn blobbasefee() -> Result {
    Err(InstrStop::NotActivated)
}

/// Undefined opcode `0xEF`, which starts every Stylus program.
///
/// Nitro checks the code of every frame before running it and hands Stylus programs to its WASM
/// runtime. A Stylus program fails at its first opcode in evm2, so this aborts the transaction
/// there; any other `0xEF` stays an undefined opcode.
#[instruction(EvmTypes = ArbEvmTypes)]
pub fn stylus_or_invalid(cx: _) -> Result {
    let version = cx.state.host().config_spec_id();
    if is_stylus_program(cx.state.message().code.original_byte_slice(), version) {
        let error = ExecutionError::Fatal(AnyError::new(StylusUnsupported));
        return Err(cx.state.fail(HostError::Execution(error)));
    }
    Err(InstrStop::OpcodeNotFound)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ARBITRUM_ONE_CHAIN_ID, ARBOS_STATE_ADDRESS, ArbBlockEnv, ArbBlockEnvExt, ArbEvmFactory,
        ArbTxEnvelope, state::l2_pricing,
    };
    use alloy_consensus::{TxLegacy, transaction::Recovered};
    use alloy_primitives::{Address, B256, TxKind, keccak256};
    use evm2::{
        bytecode::Bytecode,
        ethereum::TxEnvelope,
        evm::{AccountInfo, InMemoryDB},
        registry::HandlerError,
    };

    fn replay(current: u64, mut db: InMemoryDB) -> ArbEvm<'static> {
        let history = ArbOsStorage::BLOCKHASHES;
        db.insert_account_info(&ARBOS_STATE_ADDRESS, AccountInfo::default().with_nonce(1));
        db.insert_account_storage(&ARBOS_STATE_ADDRESS, &history.slot(0), &U256::from(256));
        // The slot about to wrap still contains block 0's hash.
        db.insert_account_storage(&ARBOS_STATE_ADDRESS, &history.slot(1), &U256::ONE);
        let block = ArbBlockEnv {
            ext: ArbBlockEnvExt { l1_block_number: Some(current), parent_hash: None },
            gas_limit: U256::from(1_000_000),
            ..Default::default()
        };
        let spec = ArbOsVersion::V8;
        ArbEvmFactory.create_evm(
            spec,
            ArbEvmFactory.version(spec, ARBITRUM_ONE_CHAIN_ID),
            block,
            db,
        )
    }

    fn blockhash_replay() -> (ArbEvm<'static>, Recovered<ArbTxEnvelope>) {
        let contract = Address::repeat_byte(0xaa);
        let mut db = InMemoryDB::default();
        // Return BLOCKHASH(256).
        let code = Bytecode::new_raw(hex!("6101004060005260206000f3").into());
        db.insert_account_info(&contract, AccountInfo::default().with_code(code));
        db.insert_account_storage(
            &ARBOS_STATE_ADDRESS,
            &ArbOsStorage::L2_PRICING.slot(l2_pricing::PER_BLOCK_GAS_LIMIT),
            &U256::from(1_000_000),
        );
        let tx = TxEnvelope::Legacy(TxLegacy {
            gas_limit: 100_000,
            to: TxKind::Call(contract),
            ..Default::default()
        });
        (replay(257, db), Recovered::new_unchecked(ArbTxEnvelope::from(tx), Address::ZERO))
    }

    #[test]
    fn implicit_history_follows_transaction_outcome() {
        let (mut evm, tx) = blockhash_replay();
        let history = ArbOsStorage::BLOCKHASHES;
        let mut block = *evm.block();
        let first = B256::repeat_byte(0xab);
        block.ext.parent_hash = Some(first);
        evm.set_block(block);
        let invalid = Recovered::new_unchecked(
            ArbTxEnvelope::from(TxEnvelope::Legacy(TxLegacy::default())),
            Address::ZERO,
        );
        assert!(evm.transact(&invalid).is_err());
        assert_eq!(history.get(evm.state_mut(), 0).unwrap(), U256::from(256));
        assert_eq!(evm.transact(&tx).unwrap().discard().output.as_ref(), first.as_slice());
        assert_eq!(history.get(evm.state_mut(), 0).unwrap(), U256::from(256));
        assert_eq!(history.get(evm.state_mut(), 1).unwrap(), U256::ONE);

        let second = B256::repeat_byte(0xcd);
        block.ext.parent_hash = Some(second);
        evm.set_block(block);
        assert_eq!(evm.transact(&tx).unwrap().commit().output.as_ref(), second.as_slice());
        assert_eq!(history.get(evm.state_mut(), 0).unwrap(), U256::from(257));
        assert_eq!(B256::from(history.get(evm.state_mut(), 1).unwrap()), second);
    }

    #[test]
    fn blockhash_requires_preparation_before_reusing_a_slot() {
        let (mut evm, tx) = blockhash_replay();
        let Err(HandlerError::Fatal(error)) = evm.transact(&tx) else {
            panic!("expected a fatal BLOCKHASH error");
        };
        assert_eq!(error.downcast_ref(), Some(&StaleL1BlockHistory { current: 257, stored: 256 }));
        let parent = B256::repeat_byte(0xab);
        ArbEvmFactory.prepare_l1_block_history(&mut evm, parent).unwrap();
        ArbEvmFactory.prepare_l1_block_history(&mut evm, B256::ZERO).unwrap();
        assert_eq!(evm.transact(&tx).unwrap().commit().output.as_ref(), parent.as_slice());
    }

    #[test]
    fn history_gap_uses_the_pre_upgrade_version() {
        let parent = B256::repeat_byte(0x12);
        for version in [7, 8] {
            let mut db = InMemoryDB::default();
            db.insert_account_storage(
                &ARBOS_STATE_ADDRESS,
                &ArbOsStorage::ROOT.slot(0),
                &U256::from(version),
            );
            let mut evm = replay(260, db);
            ArbEvmFactory.prepare_l1_block_history(&mut evm, parent).unwrap();
            // Nitro increments the old cursor before filling, leaving its slot untouched.
            assert_eq!(read_l1_blockhash(&mut evm, U256::from(256)).unwrap(), U256::ONE);
            for number in [257u64, 258] {
                let suffix = if version < 8 { [0; 8] } else { number.to_le_bytes() };
                let expected = keccak256([parent.as_slice(), &suffix].concat());
                assert_eq!(
                    B256::from(read_l1_blockhash(&mut evm, U256::from(number)).unwrap()),
                    expected
                );
            }
            assert_eq!(B256::from(read_l1_blockhash(&mut evm, U256::from(259)).unwrap()), parent);
        }
    }

    #[test]
    fn large_gap_replaces_the_entire_window() {
        let mut evm = replay(1024, InMemoryDB::default());
        for number in [U256::from(767), U256::from(1024), U256::MAX] {
            assert_eq!(read_l1_blockhash(&mut evm, number).unwrap(), U256::ZERO);
        }
        let parent = B256::repeat_byte(0xaa);
        ArbEvmFactory.prepare_l1_block_history(&mut evm, parent).unwrap();
        let oldest = keccak256([parent.as_slice(), &768u64.to_le_bytes()].concat());
        assert_eq!(B256::from(read_l1_blockhash(&mut evm, U256::from(768)).unwrap()), oldest);
        assert_eq!(B256::from(read_l1_blockhash(&mut evm, U256::from(1023)).unwrap()), parent);
    }
}
