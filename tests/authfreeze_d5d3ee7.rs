//! authfreeze-d5d3ee7 (Khubair decision 3; Toly percolator-lean d5d3ee75 `Market.insuranceAuth` @368 is
//! birth-frozen). A freeze-aware wrapper's InitMarket births asset 0's insurance authority + operator = the
//! market's stake `vault_auth` and sets the FROZEN bit (wrapper p4_flags bit 4, profile +20). The stake
//! program reads the bit and the two keys: InitPool refuses a market frozen to another key (50); Bind on a
//! frozen market makes no CPI, verifies the keys and records the creator seed once (a second Bind: 50);
//! Rotate (20) / RotateOperator (22) refuse a frozen market (50) before any CPI. The cross-program behaviour
//! (real wrapper + real stake) is tested in percolator-prog `tests/v16_five_program_crosscut.rs` `authfreeze_*`.

use percolator_stake::{error::StakeError, state, wrapper_layout as wl};
use solana_program::program_error::ProgramError;

fn pinned_market() -> Vec<u8> {
    let mut d = vec![0u8; wl::MIN_MARKET_ACCOUNT_LEN + wl::MARKET_ASSET_SLOT_LEN];
    d[0..8].copy_from_slice(&state::WRAPPER_MAGIC.to_le_bytes());
    d[8..10].copy_from_slice(&state::WRAPPER_SUPPORTED_VERSION.to_le_bytes());
    d[state::WRAPPER_OFF_KIND] = state::WRAPPER_KIND_MARKET;
    d
}

#[test]
fn authfreeze_offsets_pin_the_wrapper_profile() {
    // p4_flags is the byte after lot_exp (+19) and before the 3 zero bytes of _padding0 (+21..+24),
    // directly in front of insurance_authority (+24).
    assert_eq!(wl::ASSET_P4_FLAGS_OFF, 20);
    assert_eq!(wl::ASSET_P4_FLAGS_OFF + 4, wl::ASSET_INSURANCE_AUTHORITY_OFF);
    assert_eq!(wl::ASSET0_P4_FLAGS_OFF, wl::ASSET0_WRAPPER_START + 20);
    assert_eq!(wl::P4_FLAG_INSURANCE_AUTH_FROZEN, 1 << 4);
}

#[test]
fn authfreeze_reader_reports_the_bit_and_only_the_bit() {
    let mut d = pinned_market();
    assert_eq!(state::read_wrapper_insurance_auth_frozen(&d), Some(false));
    // Other p4 bits (INS_UNITS_REQUIRED, EXIT_REQUIRES_LOSS_CURRENT, CREATOR_FEE_PAYEE) do not read as frozen.
    d[wl::ASSET0_P4_FLAGS_OFF] = 0b0000_1101;
    assert_eq!(state::read_wrapper_insurance_auth_frozen(&d), Some(false));
    d[wl::ASSET0_P4_FLAGS_OFF] |= wl::P4_FLAG_INSURANCE_AUTH_FROZEN;
    assert_eq!(state::read_wrapper_insurance_auth_frozen(&d), Some(true));
    // Not a pinned market: no answer (the caller leaves it to the wrapper).
    let mut bad = d.clone();
    bad[8..10].copy_from_slice(&18u16.to_le_bytes());
    assert_eq!(state::read_wrapper_insurance_auth_frozen(&bad), None);
    let mut closed = d.clone();
    closed[state::WRAPPER_OFF_KIND] = state::WRAPPER_KIND_CLOSED_MARKET;
    assert_eq!(state::read_wrapper_insurance_auth_frozen(&closed), None);
}

#[test]
fn authfreeze_error_code_is_50_with_a_hint() {
    assert_eq!(ProgramError::from(StakeError::InsuranceAuthorityFrozen), ProgramError::Custom(50));
    assert!(percolator_stake::error::error_hint(50).starts_with("Insurance authority frozen"));
}
