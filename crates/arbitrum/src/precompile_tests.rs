//! Execution tests for ArbOS precompile gas charges and return data.

use super::*;
use crate::{
    ARBITRUM_ONE_CHAIN_ID, ARBOS_STATE_ADDRESS, ArbBlockEnv, ArbEvmFactory, ArbTxEnvelope,
};
use alloy_consensus::{TxLegacy, transaction::Recovered};
use alloy_primitives::TxKind;
use evm2::{
    TxResult,
    ethereum::TxEnvelope,
    evm::{AccountInfo, InMemoryDB},
    interpreter::InstrStop,
};

/// Executes a transaction with exactly `gas` available to the precompile, all of it expected
/// to be spent.
fn call(
    spec: ArbOsVersion,
    address: Address,
    method: impl SolCall,
    gas: u64,
) -> TxResult<ArbEvmTypes> {
    let caller = address!("0x00000000000000000000000000000000000ca11e");
    let mut db = InMemoryDB::default();
    db.insert_account_info(&caller, AccountInfo::default().with_balance(U256::from(1_000_000)));
    db.insert_account_info(
        &L1_PRICER_FUNDS_POOL_ADDRESS,
        AccountInfo::default().with_balance(U256::from(20)),
    );
    db.insert_account_info(&ARBOS_STATE_ADDRESS, AccountInfo::default().with_nonce(1));
    let (l1, l2) = (ArbOsStorage::L1_PRICING, ArbOsStorage::L2_PRICING);
    for (slot, value) in [
        (l2.slot(l2_pricing::PER_BLOCK_GAS_LIMIT), 32_000_000),
        (l2.slot(l2_pricing::PER_TX_GAS_LIMIT), 32_000_000),
        (l1.open(&[0]).slot(0), 8),
        (l1.slot(l1_pricing::FUNDS_DUE_FOR_REWARDS), 5),
        (l1.slot(l1_pricing::L1_FEES_AVAILABLE), 11),
        (l2.slot(2), 4),
        (ArbOsStorage::MULTI_GAS_CONSTRAINTS.slot(0), 1),
        (l2.open(&[2]).slot(9), 99),
    ] {
        db.insert_account_storage(&ARBOS_STATE_ADDRESS, &slot, &U256::from(value));
    }
    let block = ArbBlockEnv {
        basefee: U256::from(10),
        gas_limit: U256::from(32_000_000),
        ..Default::default()
    };
    let version = ArbEvmFactory.version(spec, ARBITRUM_ONE_CHAIN_ID);
    let mut evm = ArbEvmFactory.create_evm(spec, version, block, db);
    let input = method.abi_encode();
    let intrinsic = 21_000 + input.iter().map(|&b| if b == 0 { 4 } else { 16 }).sum::<u64>();
    let gas_limit = intrinsic + gas;
    let tx = TxEnvelope::Legacy(TxLegacy {
        chain_id: Some(ARBITRUM_ONE_CHAIN_ID),
        gas_price: 10,
        gas_limit,
        to: TxKind::Call(address),
        input: input.into(),
        ..Default::default()
    });
    let tx = Recovered::new_unchecked(ArbTxEnvelope::from(tx), caller);
    let result = evm.transact(&tx).unwrap().commit();
    assert_eq!(result.tx_gas_used(), gas_limit);
    result
}

#[test]
fn method_out_of_gas_reverts_from_arbos_11() {
    for (spec, stop) in
        [(ArbOsVersion::V10, InstrStop::PrecompileOOG), (ArbOsVersion::V11, InstrStop::Revert)]
    {
        let price =
            |gas| call(spec, ARB_GAS_INFO_ADDRESS, IArbGasInfo::getMinimumGasPriceCall {}, gas);
        assert_eq!(price(799).stop, InstrStop::PrecompileOOG);
        assert_eq!(price(1_599).stop, stop);
        assert_eq!(price(1_602).stop, InstrStop::Revert);
        let balance = IArbInfo::getBalanceCall { account: Address::ZERO };
        assert_eq!(call(spec, ARB_INFO_ADDRESS, balance, 800 + 3 + 699).stop, stop);
    }
    // The InvalidBlockNumber error needs three words, one gas more than is available.
    let hash = IArbSys::arbBlockHashCall { arbBlockNum: U256::MAX };
    let result = call(ArbOsVersion::V11, ARB_SYS_ADDRESS, hash, 800 + 3 + 8);
    assert_eq!(result.stop, InstrStop::Revert);
    assert!(result.output.is_empty());
}

#[test]
fn surplus_switches_from_pool_balance_to_available_fees() {
    for (spec, reads, expected) in [(ArbOsVersion::V9, 2, 7i64), (ArbOsVersion::V10, 3, -2)] {
        let method = IArbGasInfo::getL1PricingSurplusCall {};
        let result = call(spec, ARB_GAS_INFO_ADDRESS, method, 800 + reads * 800 + 3);
        assert!(result.status);
        assert_eq!(result.output, expected.abi_encode());
    }
}

#[test]
fn multi_gas_getters_charge_legacy_reads_but_return_fallbacks() {
    let constraints = IArbGasInfo::getMultiGasPricingConstraintsCall {};
    let fees = IArbGasInfo::getMultiGasBaseFeeCall {};
    assert_eq!(
        call(ArbOsVersion::V59, ARB_GAS_INFO_ADDRESS, constraints.clone(), 10_000).stop,
        InstrStop::Revert
    );
    assert_eq!(
        call(ArbOsVersion::V59, ARB_GAS_INFO_ADDRESS, fees.clone(), 10_000).stop,
        InstrStop::Revert
    );
    for (spec, reads, fee) in [(ArbOsVersion::V60, 10, 4), (ArbOsVersion::V61, 9, 10)] {
        let result = call(spec, ARB_GAS_INFO_ADDRESS, constraints.clone(), 800 + 800 + 6);
        assert!(result.status);
        assert_eq!(result.output, (U256::from(32), U256::ZERO).abi_encode_params());
        let result = call(spec, ARB_GAS_INFO_ADDRESS, fees.clone(), 800 + reads * 800 + 11 * 3);
        assert!(result.status);
        assert_eq!(result.output, vec![U256::from(fee); 9].abi_encode());
    }
}
