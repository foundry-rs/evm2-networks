//! Arc's SELFDESTRUCT overlay.

use crate::{
    ArcEvmTypes, ArcHardfork,
    transfer::{self, ERR_BLOCKED_ADDRESS, ERR_SELFDESTRUCTED_BALANCE_INCREASED, ERR_ZERO_ADDRESS},
};
use alloy_primitives::Address;
use evm2::{
    interpreter::{
        InstrStop, InterpreterState, Pc, Result, StackMut, instructions,
        private::{Instruction, InstructionFlags},
    },
    utils::WordExt,
};

type State<'s, 'f, 'h> = &'s mut InterpreterState<'f, 'h, ArcEvmTypes>;

/// `SELFDESTRUCT` with arc-node's checks on the beneficiary of a non-zero balance.
#[derive(Debug)]
pub struct ArcSelfDestruct(());

impl Instruction<ArcEvmTypes> for ArcSelfDestruct {
    const FLAGS: InstructionFlags = InstructionFlags::DYNAMIC_GAS;

    fn execute(pc: &mut Pc, stack: StackMut<'_>, state: State<'_, '_, '_>) -> Result {
        if let Some(target) = stack.peek(0) {
            check_selfdestruct(state, target.to_address())?;
        }
        instructions::selfdestruct::<ArcEvmTypes>::execute(pc, stack, state)
    }
}

/// Ends the frame with a revert carrying `reason`, keeping its gas, as arc-node does.
fn revert_frame(state: State<'_, '_, '_>, reason: &str) -> Result {
    let output = transfer::revert_reason(reason);
    let memory = state.memory();
    let offset = memory.len();
    memory.resize(offset, output.len())?;
    memory.set(offset, &output);
    state.set_output(offset as u32..(offset + output.len()) as u32);
    Err(InstrStop::Revert)
}

/// Applies arc-node's `SELFDESTRUCT` checks before evm2 moves the balance to `target`.
fn check_selfdestruct(state: State<'_, '_, '_>, target: Address) -> Result {
    if state.is_static() {
        return Ok(());
    }
    let contract = state.message().destination;
    let balance = state.host().state_mut().account(&contract).map(|account| account.balance());
    let balance = balance.map_err(|error| state.fail(error))?;
    if balance.is_zero() {
        return Ok(());
    }
    if target.is_zero() {
        return revert_frame(state, ERR_ZERO_ADDRESS);
    }
    if target == contract {
        return Err(InstrStop::Revert);
    }
    let fail_closed = state.host().config_spec_id().is_active(ArcHardfork::Zero7);
    for account in [target, contract] {
        match transfer::is_blocklisted(state.host(), account) {
            Ok(true) => return revert_frame(state, ERR_BLOCKED_ADDRESS),
            Ok(false) => {}
            Err(error) if fail_closed => return Err(state.fail(error)),
            Err(_) => {}
        }
    }
    // A self-destructed account was touched in this transaction, so probing it leaves warmth as is.
    let destructed =
        state.host().state_mut().account(&target).map(|account| account.is_destructed());
    let destructed = destructed.map_err(|error| state.fail(error))?;
    if destructed {
        return revert_frame(state, ERR_SELFDESTRUCTED_BALANCE_INCREASED);
    }
    Ok(())
}
