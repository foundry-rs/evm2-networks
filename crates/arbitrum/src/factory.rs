//! Arbitrum EVM factory.

use crate::{
    ARBOS_STATE_ADDRESS, ArbBlockEnv, ArbEvm, ArbEvmExt, ArbEvmTypes, ArbOsVersion,
    arbitrum_precompiles, arbitrum_tx_registry, arbitrum_version,
    state::{ArbOsStorage, l2_pricing, root},
};
use alloy_primitives::{B256, U256, keccak256};
use evm2::{
    DatabaseError, Evm, ExecutionConfig, Precompiles, TxResult, Version,
    bytecode::Bytecode,
    evm::{AccountInfo, DynDatabase},
    interpreter::op,
    precompiles::PrecompileId,
    registry::TxRegistry,
};

// Nitro's arbosState.versionOffset and chainIdOffset.
const VERSION_OFFSET: u64 = 0;
const CHAIN_ID_OFFSET: u64 = 4;

/// Factory for Arbitrum evm2 instances.
///
/// The inherent methods follow the naming of reth's evm2 `EvmFactory` trait.
#[derive(Clone, Debug, Default)]
pub struct ArbEvmFactory;

impl ArbEvmFactory {
    /// Returns the runtime version for an ArbOS version and chain ID.
    pub const fn version(&self, spec: ArbOsVersion, chain_id: u64) -> Version {
        arbitrum_version(spec, chain_id)
    }

    /// Returns the execution config for an ArbOS version and runtime version.
    pub fn execution_config(
        &self,
        spec: ArbOsVersion,
        version: Version,
    ) -> ExecutionConfig<ArbEvmTypes> {
        ExecutionConfig::for_spec_and_version(spec, version)
    }

    /// Returns the transaction registry for an ArbOS version.
    pub fn tx_registry(
        &self,
        spec: ArbOsVersion,
    ) -> TxRegistry<ArbEvmTypes, TxResult<ArbEvmTypes>> {
        arbitrum_tx_registry(spec)
    }

    /// Returns the precompiles for an ArbOS version.
    pub fn precompiles(&self, spec: ArbOsVersion) -> Precompiles<ArbEvmTypes> {
        arbitrum_precompiles(spec)
    }

    /// Installs the Arbitrum precompiles for the EVM's active ArbOS version.
    ///
    /// Call this after the EVM's execution config changes ArbOS version.
    pub fn configure_evm(&self, evm: &mut ArbEvm<'_>) {
        let spec = evm.config_spec_id();
        evm.set_precompiles(self.precompiles(spec));
    }

    /// Creates an Arbitrum EVM for an ArbOS version, runtime version, block environment and
    /// database.
    pub fn create_evm<'a>(
        &self,
        spec: ArbOsVersion,
        version: Version,
        block: ArbBlockEnv,
        db: impl DynDatabase + 'a,
    ) -> ArbEvm<'a> {
        Evm::new_with_execution_config_and_ext(
            self.execution_config(spec, version),
            spec,
            block,
            self.tx_registry(spec),
            db,
            self.precompiles(spec),
            ArbEvmExt::default(),
        )
    }

    /// Applies the L1 hash history part of Nitro's `startBlock` before replaying transactions.
    ///
    /// Set the block environment's L1 number from the current header and pass its L2 parent hash
    /// (zero at genesis). The header already includes the pre-ArbOS 8 increment. With no header
    /// number, or if the number hasn't advanced, the stored history is left alone.
    ///
    /// Call between transactions. Writes go to the EVM's accepted overlay, not the backing DB.
    pub fn prepare_l1_block_history(
        &self,
        evm: &mut ArbEvm<'_>,
        parent_hash: B256,
    ) -> Result<(), DatabaseError> {
        Self::record_l1_history(evm, parent_hash, |evm, offset, value| {
            let key = ArbOsStorage::BLOCKHASHES.slot(offset);
            evm.overlay_db_mut().insert_account_storage(&ARBOS_STATE_ADDRESS, &key, &value);
            Ok(())
        })
    }

    pub(crate) fn record_l1_history(
        evm: &mut ArbEvm<'_>,
        parent_hash: B256,
        mut set: impl FnMut(&mut ArbEvm<'_>, u64, U256) -> Result<(), DatabaseError>,
    ) -> Result<(), DatabaseError> {
        let Some(current) = evm.block().ext.l1_block_number else { return Ok(()) };
        let history = ArbOsStorage::BLOCKHASHES;
        let stored = history.get(evm.state_mut(), 0)?.saturating_to::<u64>();
        if current <= stored {
            return Ok(());
        }

        let last = current - 1;
        // RecordNewL1Block starts filling *after* the old cursor and only retains 256 hashes.
        let first = (stored + 1).max(current.saturating_sub(256));
        // Nitro upgrades after recording history. Prefer the parent state's version (root
        // offset 0) over the configured version on an upgrade block.
        let mut numbered = evm.config_spec_id().enables(ArbOsVersion::V8);
        if first < last {
            let version = ArbOsStorage::ROOT.get(evm.state_mut(), VERSION_OFFSET)?;
            if !version.is_zero() {
                numbered = version >= U256::from(u64::from(ArbOsVersion::V8));
            }
        }
        let mut input = [0; 40];
        input[..32].copy_from_slice(parent_hash.as_slice());
        for number in first..last {
            if numbered {
                input[32..].copy_from_slice(&number.to_le_bytes());
            }
            set(evm, 1 + number % 256, keccak256(input).into())?;
        }
        set(evm, 1 + last % 256, parent_hash.into())?;
        set(evm, 0, U256::from(current))
    }

    /// Seeds the ArbOS execution state in the accepted overlay of an empty local chain.
    ///
    /// Call once before the first transaction, never when forking. A nonzero ArbOS version
    /// indicates that the chain is already initialized and leaves all state untouched.
    /// The local block supplies the starting base fee. L1 posting costs remain zero unless
    /// the caller configures the chain's L1 price per unit.
    pub fn initialize_local_state(&self, evm: &mut ArbEvm<'_>) -> Result<(), DatabaseError> {
        let root = ArbOsStorage::ROOT;
        if !root.get(evm.state_mut(), VERSION_OFFSET)?.is_zero() {
            return Ok(());
        }

        let spec = evm.config_spec_id();
        let chain_id = evm.version().chain_id;
        let basefee = evm.block().basefee;
        let precompiles = evm.precompiles().precompile_ids();
        let db = evm.state_mut().overlay_db_mut();
        db.insert_account_info(&ARBOS_STATE_ADDRESS, AccountInfo::default().with_nonce(1));
        let mut set = |space: ArbOsStorage, offset, value| {
            db.insert_account_storage(&ARBOS_STATE_ADDRESS, &space.slot(offset), &value);
        };
        set(root, VERSION_OFFSET, U256::from(u64::from(spec)));
        set(root, CHAIN_ID_OFFSET, U256::from(chain_id));
        if spec.enables(ArbOsVersion::V20) {
            set(root, root::BROTLI_COMPRESSION_LEVEL, U256::ONE);
        }

        // Nitro's l2pricing.InitializeL2PricingState and fresh chain upgrades.
        let pricing = ArbOsStorage::L2_PRICING;
        let (speed, block_limit) = if spec.enables(ArbOsVersion::V6) {
            (7_000_000, 32_000_000)
        } else {
            (1_000_000, 20_000_000)
        };
        set(pricing, l2_pricing::SPEED_LIMIT_PER_SECOND, U256::from(speed));
        set(pricing, l2_pricing::MIN_BASE_FEE_WEI, U256::from(100_000_000));
        set(pricing, l2_pricing::PRICING_INERTIA, U256::from(102));
        set(pricing, l2_pricing::BACKLOG_TOLERANCE, U256::from(10));
        set(pricing, l2_pricing::BASE_FEE_WEI, basefee);
        set(pricing, l2_pricing::PER_BLOCK_GAS_LIMIT, U256::from(block_limit));
        if spec.enables(ArbOsVersion::V50) {
            set(pricing, l2_pricing::PER_TX_GAS_LIMIT, U256::from(32_000_000));
        }

        // Only ArbOS precompiles carry fake code for Solidity's contract existence check.
        let sentinel = AccountInfo::default().with_code(Bytecode::new_raw([op::INVALID].into()));
        for (address, id) in precompiles {
            if matches!(id, PrecompileId::Custom(_)) {
                db.insert_account_info(&address, sentinel.clone());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ARB_GAS_INFO_ADDRESS, ARB_SYS_ADDRESS, ArbTxEnvelope, precompiles::IArbGasInfo};
    use alloy_consensus::{TxLegacy, transaction::Recovered};
    use alloy_primitives::{Address, TxKind, hex};
    use alloy_sol_types::SolCall;
    use evm2::{ethereum::TxEnvelope, evm::InMemoryDB, interpreter::InstrStop};

    fn local_evm(spec: ArbOsVersion) -> ArbEvm<'static> {
        let block = ArbBlockEnv {
            gas_limit: U256::from(1_000_000),
            basefee: U256::from(7),
            ..Default::default()
        };
        let version = ArbEvmFactory.version(spec, 31337);
        ArbEvmFactory.create_evm(spec, version, block, InMemoryDB::default())
    }

    fn gas_info_call(evm: &mut ArbEvm<'_>, selector: [u8; 4]) -> U256 {
        let sender = Address::repeat_byte(0xaa);
        evm.overlay_db_mut().insert_account_info(
            &sender,
            AccountInfo::default().with_balance(U256::from(10_000_000)),
        );
        let tx = TxEnvelope::Legacy(TxLegacy {
            gas_limit: 100_000,
            gas_price: 7,
            to: TxKind::Call(ARB_GAS_INFO_ADDRESS),
            input: selector.into(),
            ..Default::default()
        });
        let tx = Recovered::new_unchecked(ArbTxEnvelope::from(tx), sender);
        let result = evm.transact(&tx).unwrap().discard();
        assert!(result.status);
        U256::from_be_slice(&result.output[..32])
    }

    #[test]
    fn local_gas_info_returns_nitro_pricing_defaults() {
        for (spec, speed) in [(ArbOsVersion::V5, 1_000_000), (ArbOsVersion::V50, 7_000_000)] {
            let mut evm = local_evm(spec);
            ArbEvmFactory.initialize_local_state(&mut evm).unwrap();
            for (selector, expected) in [
                (IArbGasInfo::getGasAccountingParamsCall::SELECTOR, speed),
                (IArbGasInfo::getMinimumGasPriceCall::SELECTOR, 100_000_000),
                (IArbGasInfo::getPricingInertiaCall::SELECTOR, 102),
                (IArbGasInfo::getGasBacklogToleranceCall::SELECTOR, 10),
            ] {
                assert_eq!(gas_info_call(&mut evm, selector), U256::from(expected));
            }
        }
    }

    #[test]
    fn isolated_call_preserves_only_the_enclosing_transaction() {
        let mut evm = local_evm(ArbOsVersion::V50);
        ArbEvmFactory.initialize_local_state(&mut evm).unwrap();
        let outer = ArbEvmExt {
            sender: Address::repeat_byte(0xcc),
            paid_gas_price: U256::from(9),
            poster_gas: 31,
            poster_fee: U256::from(279),
            preserve_transaction: true,
            ..Default::default()
        };
        *evm.ext_mut() = outer;
        let selector = IArbGasInfo::getCurrentTxL1GasFeesCall::SELECTOR;
        assert_eq!(gas_info_call(&mut evm, selector), outer.poster_fee);
        assert_eq!(*evm.ext(), outer);
        evm.ext_mut().preserve_transaction = false;
        assert_eq!(gas_info_call(&mut evm, selector), U256::ZERO);
        assert_eq!(evm.ext().sender, Address::repeat_byte(0xaa));
    }

    #[test]
    fn local_state_follows_nitro_genesis_upgrades() {
        for (spec, compression, block_limit, tx_limit) in [
            (ArbOsVersion::V5, 0, 20_000_000, 0),
            (ArbOsVersion::V6, 0, 32_000_000, 0),
            (ArbOsVersion::V20, 1, 32_000_000, 0),
            (ArbOsVersion::V50, 1, 32_000_000, 32_000_000),
        ] {
            let mut evm = local_evm(spec);
            assert!(evm.read_account_info(&ARBOS_STATE_ADDRESS).unwrap().is_none());
            ArbEvmFactory.initialize_local_state(&mut evm).unwrap();
            assert_eq!(evm.read_account_info(&ARBOS_STATE_ADDRESS).unwrap().unwrap().nonce, 1);
            let state = evm.state_mut();
            let root = ArbOsStorage::ROOT;
            let pricing = ArbOsStorage::L2_PRICING;
            assert_eq!(root.get(state, 0).unwrap(), U256::from(u64::from(spec)));
            assert_eq!(root.get(state, 4).unwrap(), U256::from(31337));
            assert_eq!(
                root.get(state, root::BROTLI_COMPRESSION_LEVEL).unwrap(),
                U256::from(compression)
            );
            assert_eq!(pricing.get(state, l2_pricing::BASE_FEE_WEI).unwrap(), U256::from(7));
            assert_eq!(
                pricing.get(state, l2_pricing::PER_BLOCK_GAS_LIMIT).unwrap(),
                U256::from(block_limit)
            );
            assert_eq!(
                pricing.get(state, l2_pricing::PER_TX_GAS_LIMIT).unwrap(),
                U256::from(tx_limit)
            );
            assert_eq!(
                state.code_untracked(&ARB_SYS_ADDRESS).unwrap().original_byte_slice(),
                &[op::INVALID]
            );
            assert!(state.code_untracked(&Address::with_last_byte(1)).unwrap().is_empty());
            let arb_wasm = state.code_untracked(&Address::with_last_byte(0x71)).unwrap();
            assert_eq!(!arb_wasm.is_empty(), spec.enables(ArbOsVersion::V30));
        }
    }

    #[test]
    fn initialized_state_is_untouched() {
        let mut evm = local_evm(ArbOsVersion::V50);
        let db = evm.state_mut().overlay_db_mut();
        db.insert_account_info(&ARBOS_STATE_ADDRESS, AccountInfo::default().with_nonce(3));
        db.insert_account_storage(
            &ARBOS_STATE_ADDRESS,
            &ArbOsStorage::ROOT.slot(0),
            &U256::from(40),
        );
        ArbEvmFactory.initialize_local_state(&mut evm).unwrap();
        assert_eq!(evm.read_account_info(&ARBOS_STATE_ADDRESS).unwrap().unwrap().nonce, 3);
        assert_eq!(ArbOsStorage::ROOT.get(evm.state_mut(), 0).unwrap(), U256::from(40));
        assert!(evm.read_account_info(&ARB_SYS_ADDRESS).unwrap().is_none());
    }

    #[test]
    fn delegation_to_arb_sys_skips_the_sentinel_from_dia() {
        let sender = Address::repeat_byte(0xaa);
        let authority = Address::with_last_byte(0x80);
        let wrapper = Address::repeat_byte(0xbb);
        for (spec, succeeds) in
            [(ArbOsVersion::V40, false), (ArbOsVersion::V50, true), (ArbOsVersion::V60, true)]
        {
            let mut evm = local_evm(spec);
            ArbEvmFactory.initialize_local_state(&mut evm).unwrap();
            let db = evm.state_mut().overlay_db_mut();
            db.insert_account_info(
                &sender,
                AccountInfo::default().with_balance(U256::from(10_000_000)),
            );
            db.insert_account_info(
                &authority,
                AccountInfo::default().with_code(Bytecode::new_eip7702(ARB_SYS_ADDRESS)),
            );
            // CALL the authority at 0x80 and return its success bit as a word.
            let code = Bytecode::new_raw(hex!("5f5f5f5f5f60805af15f5260205ff3").into());
            db.insert_account_info(&wrapper, AccountInfo::default().with_code(code));
            for (nonce, target) in [(0, authority), (1, wrapper)] {
                let tx = TxEnvelope::Legacy(TxLegacy {
                    nonce,
                    gas_limit: 100_000,
                    gas_price: 7,
                    to: TxKind::Call(target),
                    ..Default::default()
                });
                let tx = Recovered::new_unchecked(ArbTxEnvelope::from(tx), sender);
                let result = evm.transact(&tx).unwrap().commit();
                if target == wrapper {
                    assert!(result.status);
                    assert_eq!(result.output.as_ref(), U256::from(succeeds).to_be_bytes::<32>());
                } else if succeeds {
                    assert!(result.status);
                    assert!(result.output.is_empty());
                } else {
                    assert_eq!(result.stop, InstrStop::InvalidFEOpcode);
                }
            }
        }
    }
}
