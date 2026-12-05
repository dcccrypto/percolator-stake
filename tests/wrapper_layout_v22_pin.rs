//! v2.2 layout pin (wrapper VERSION 19 / engine layout 19; wrapper f576bffc, engine 4ceac24a),
//! updated for the upstream 083a0d08 port (engine header 806 -> 790, header offsets -16).
//!
//! Wave B grew the engine config by 40 B, so the engine header (`MARKET_GROUP_LEN`) grew
//! 758 -> 806 and EVERY asset slot, plus the two header fields stake reads that sit after the
//! config, moved +40. The wrapper per-asset profile offsets (inside the fixed 1024 B wrapper
//! region) did not. This file pins the numbers by value and as a delta against the v2.1
//! values, so a future edit to one input of `wrapper_layout` cannot pass by also editing the
//! assert next to it. The real-bytes proof is `f9_wrapper_layout_pin` (real InitMarket +
//! ResolveMarket against the wrapper .so) and the CPI e2e suites (the wrapper rejects a wrong
//! `market_id` / `authority_epoch` / `intent_id` with Custom(65) / EngineStale).

use percolator_stake::{state, wrapper_layout as w};

// v2.1 (VERSION 18, engine layout 18) values, as shipped in cpi.rs / state.rs before v2.2.
const V21_ASSET0_WRAPPER_START: usize = 1350;
const V21_ASSET0_MARKET_ID_OFF: usize = 2374;
const V21_ASSET0_AUTHORITY_EPOCH_OFF: usize = 1934;
const V21_ASSET0_INSURANCE_TOP_UP_OFF: usize = 1846;
const V21_FRONTIER_OFF: usize = 1173;
const V21_BACKING_FEE_LONG_OFF: usize = 1870;
const V21_BACKING_FEE_SHORT_OFF: usize = 1878;
const V21_TRADE_FEE_OFF: usize = 1886;
const V21_MODE_OFF: usize = 1218;
// v2.2 rc23 (before the upstream 083a0d08 port dropped 16 header bytes).
const V22_RC23_MODE_OFF: usize = 1266;

#[test]
fn every_slab_offset_moved_by_exactly_the_config_growth() {
    let d = w::MARKET_GROUP_LEN - w::V21_MARKET_GROUP_LEN;
    // v2.2 grew the config by 48 B (32 + two appended u64); the upstream 083a0d08 port then
    // dropped the 16-byte public_b_chunk_atoms field: net +32 vs v2.1.
    assert_eq!(d, 32, "engine V16Config: +48 B in v2.2, -16 B for the 083a0d08 port");
    assert_eq!(w::V22_RC23_MARKET_GROUP_LEN - w::MARKET_GROUP_LEN, 16);
    assert_eq!(w::ASSET0_WRAPPER_START, V21_ASSET0_WRAPPER_START + d);
    assert_eq!(w::ASSET0_MARKET_ID_OFF, V21_ASSET0_MARKET_ID_OFF + d);
    assert_eq!(w::ASSET0_AUTHORITY_EPOCH_OFF, V21_ASSET0_AUTHORITY_EPOCH_OFF + d);
    assert_eq!(w::ASSET0_INSURANCE_TOP_UP_OFF, V21_ASSET0_INSURANCE_TOP_UP_OFF + d);
    assert_eq!(w::ASSET0_BACKING_FEE_LONG_OFF, V21_BACKING_FEE_LONG_OFF + d);
    assert_eq!(w::ASSET0_BACKING_FEE_SHORT_OFF, V21_BACKING_FEE_SHORT_OFF + d);
    assert_eq!(w::ASSET0_TRADE_FEE_OFF, V21_TRADE_FEE_OFF + d);
    // The two header fields sit AFTER the config, so they move by the same delta.
    assert_eq!(w::MARKET_ASSET_GENERATION_FRONTIER_OFF, V21_FRONTIER_OFF + d);
    assert_eq!(w::MARKET_MODE_OFF, V21_MODE_OFF + d);
}

#[test]
fn v22_absolute_values() {
    assert_eq!(w::WRAPPER_VERSION, 19);
    assert_eq!(w::MARKET_GROUP_OFF, 592);
    assert_eq!(w::MARKET_GROUP_LEN, 790);
    assert_eq!(w::ASSET0_WRAPPER_START, 1382);
    assert_eq!(w::ASSET0_MARKET_ID_OFF, 2406);
    assert_eq!(w::ASSET0_AUTHORITY_EPOCH_OFF, 1966);
    assert_eq!(w::ASSET0_INSURANCE_TOP_UP_OFF, 1878);
    assert_eq!(w::MARKET_ASSET_GENERATION_FRONTIER_OFF, 1205);
    assert_eq!(w::MARKET_MODE_OFF, 1250);
    assert_eq!(w::MARKET_VAULT_OFF, 909);
    assert_eq!(w::MARKET_INSURANCE_OFF, 925);
    assert_eq!(w::MARKET_INS_CREDIT_RESERVED_OFF, 1069);
    assert_eq!(w::MARKET_INS_BUDGET_TOTAL_OFF, 1085);
    // A cap-1 market: header 592 + engine header 790 + one asset slot (1024 wrapper blob + 1701 engine slot).
    assert_eq!(w::MARKET_GROUP_OFF + w::MARKET_GROUP_LEN + 2725, 4107);
    assert_eq!(w::MARKET_ASSET_SLOT_LEN, 2725);
    assert_eq!(w::ASSET_STALE_COUNT_LONG_OFF, 369);
    assert_eq!(w::SLOT_INS_BUDGET_LONG_OFF, 659);
    assert_eq!(w::ASSET0_STALE_COUNT_LONG_OFF, 2775);
    assert_eq!(w::ASSET0_INS_BUDGET_LONG_OFF, 3065);
    assert_eq!(w::ASSET0_INS_SPENT_SHORT_OFF, 3113);
}

#[test]
fn state_and_cpi_consume_the_single_source() {
    assert_eq!(state::WRAPPER_SUPPORTED_VERSION, w::WRAPPER_VERSION);
    assert_eq!(state::WRAPPER_OFF_MODE, w::MARKET_MODE_OFF);
    assert_eq!(state::WRAPPER_MIN_MARKET_LEN, w::MIN_MARKET_ACCOUNT_LEN);
    // The v2.1 header version must NOT be accepted by the terminal reader.
    assert_ne!(state::WRAPPER_SUPPORTED_VERSION, 18);
}

/// Behavioural pin: a slab whose mode byte sits at the v2.1 offset (1218) or the v2.2 rc23 offset
/// (1266) and NOT at 1250 must not read as Resolved. Under a stale-offset program it is.
#[test]
fn terminal_reader_does_not_look_at_the_v21_mode_byte() {
    let mut d = vec![0u8; 4107];
    d[0..8].copy_from_slice(&state::WRAPPER_MAGIC.to_le_bytes());
    d[8..10].copy_from_slice(&state::WRAPPER_SUPPORTED_VERSION.to_le_bytes());
    d[state::WRAPPER_OFF_KIND] = state::WRAPPER_KIND_MARKET;
    d[V21_MODE_OFF] = 1; // a v2.1 reader would call this Resolved
    assert_eq!(state::read_wrapper_terminal(&d), state::WrapperTerminal::NotTerminal);
    d[V21_MODE_OFF] = 0;
    d[V22_RC23_MODE_OFF] = 1; // a pre-083a0d08 reader would call this Resolved
    assert_eq!(state::read_wrapper_terminal(&d), state::WrapperTerminal::NotTerminal);
    d[V22_RC23_MODE_OFF] = 0;
    d[w::MARKET_MODE_OFF] = 1;
    assert_eq!(state::read_wrapper_terminal(&d), state::WrapperTerminal::Resolved);
}

/// The 083a0d08 port shrank the engine header 806 -> 790 with no VERSION bump, and engine
/// 514e416d grew each asset slot 2661 -> 2725, also with no VERSION bump. An rc23 / live
/// db019142 market (592 + 806 + n x 2661, VERSION 19) and the #354 header-only pin
/// (592 + 790 + n x 2661) must be refused by every raw reader, not misread.
#[test]
fn an_rc23_806_byte_header_market_is_refused_by_length() {
    let stamp = |len: usize| {
        let mut d = vec![0u8; len];
        d[0..8].copy_from_slice(&state::WRAPPER_MAGIC.to_le_bytes());
        d[8..10].copy_from_slice(&state::WRAPPER_SUPPORTED_VERSION.to_le_bytes());
        d[state::WRAPPER_OFF_KIND] = state::WRAPPER_KIND_MARKET;
        d
    };
    for n in [1usize, 2, 4] {
        let new = stamp(w::MARKET_GROUP_OFF + w::MARKET_GROUP_LEN + n * w::MARKET_ASSET_SLOT_LEN);
        let old = stamp(w::MARKET_GROUP_OFF + w::V22_RC23_MARKET_GROUP_LEN + n * w::MARKET_ASSET_SLOT_LEN);
        assert!(w::header_is_pinned(&new), "790-byte layout, {n} slots");
        assert!(!w::header_is_pinned(&old), "806-byte layout, {n} slots");
        let mut old_resolved = old.clone();
        old_resolved[V22_RC23_MODE_OFF] = 1;
        assert_eq!(state::read_wrapper_terminal(&old_resolved), state::WrapperTerminal::UnknownLayout);
        assert_eq!(state::read_wrapper_engine_insurance(&old), None);
        assert_eq!(state::read_wrapper_terminal(&new), state::WrapperTerminal::NotTerminal);
    }
    // Live v2.2 devnet markets (db019142, 4059 B) and the #354 header-only pin (4043 B).
    for stale in [4059usize, 4043] {
        let d = stamp(stale);
        assert!(!w::header_is_pinned(&d), "{stale}-byte market must not tile 1382+2725");
        assert_eq!(state::read_wrapper_terminal(&d), state::WrapperTerminal::UnknownLayout);
        assert_eq!(state::read_wrapper_engine_insurance(&d), None);
    }
    assert!(w::header_is_pinned(&stamp(4107)));
}
