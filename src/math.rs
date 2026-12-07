//! Pure LP math — extracted for Kani formal verification.
//!
//! No Solana/Pubkey dependencies. Just arithmetic.
//! Kani can verify these functions exhaustively.

/// N7 hardening (CONSOLIDATED-PLAN §2.2): virtual shares/assets added to both
/// sides of the pro-rata LP pricing ratio, ERC4626-"decimals offset"-style.
/// Without this, a pool with a small real supply/value is priced using ONLY
/// the tracked counters — an attacker who becomes sole/first LP holder, then
/// donates raw collateral directly to the vault token account (bypassing
/// `Deposit`) and cranks the permissionless `AccrueFees` (BOTH pool modes since
/// 2026-07-19 — mode-0 insurance pools also accrue fees, so `state.rs`'s
/// `total_pool_value()` folds `total_fees_earned` in for mode 0 as well; this
/// comment previously said "mode-1 pools only", which is stale and understated
/// the reach, because `InitPool` hardcodes mode 0 and the processor notes that
/// "every real client calls InitPool (mode 0)"),
/// could book that donation as "fees" and inflate the tracked share price
/// arbitrarily cheaply (the donation stays 100% attacker-owned the whole
/// time — a later victim `Deposit` then rounds `calc_lp_for_deposit` down to
/// 0 and reverts with `ZeroSharesMinted`, DoSing every deposit below the
/// inflated price). Adding a fixed virtual offset to BOTH the numerator and
/// denominator of the pro-rata ratio makes every donation-then-accrue round
/// cost the attacker a small, permanent, unrecoverable dilution against the
/// virtual (unowned) share — the classic single-asset-vault countermeasure.
///
/// #290 UPDATE: for mode-0 pools the donation half of this vector is now closed at
/// the source. `AccrueFees` and the pre-accrue guard book surplus only up to the
/// wrapper's not-yet-booked tag-87 payouts (`processor.rs::accrue_fees_inner`), so
/// a raw donation no longer moves a mode-0 share price before the close-out. The offset and the
/// MINIMUM_LIQUIDITY lock remain the defense for mode-1 pools, and remain
/// defense-in-depth for mode 0.
/// Kept at the minimal canonical value of 1 (not scaled to token decimals):
/// larger offsets would materially reprice small-magnitude test/production
/// pools (see math.rs unit tests), and the primary defense against the
/// donation attack described above is the MINIMUM_LIQUIDITY dead-share lock
/// applied by the caller (`processor.rs::process_deposit`) at genesis
/// deposit — this offset is deliberate defense-in-depth on top of that, not
/// the sole mitigation.
const VIRTUAL_SHARES: u128 = 1;
const VIRTUAL_ASSETS: u128 = 1;

/// Calculate LP tokens for a deposit.
///
/// # Arguments
/// * `total_lp_supply` - Current total LP tokens in circulation
/// * `total_pool_value` - Current total pool value (deposited - withdrawn)
/// * `deposit_amount` - Amount of collateral being deposited
///
/// # Returns
/// * `Some(lp_tokens)` - LP tokens to mint (rounds DOWN — pool-favoring)
/// * `None` - Arithmetic overflow
///
/// # Invariant
/// First depositor (supply == 0): gets 1:1 LP tokens.
/// Subsequent: `lp = amount * (supply + VIRTUAL_SHARES) / (pool_value + VIRTUAL_ASSETS)`
/// (pro-rata with N7 virtual-offset, rounded down).
pub fn calc_lp_for_deposit(
    total_lp_supply: u64,
    total_pool_value: u64,
    deposit_amount: u64,
) -> Option<u64> {
    if total_lp_supply == 0 && total_pool_value == 0 {
        // True first depositor — 1:1. (With the virtual offset applied uniformly,
        // this equals (deposit * VIRTUAL_SHARES) / VIRTUAL_ASSETS = deposit exactly,
        // since VIRTUAL_SHARES == VIRTUAL_ASSETS; kept as an explicit branch for
        // clarity and to avoid a redundant division on the hot bootstrap path.)
        Some(deposit_amount)
    } else if total_lp_supply == 0 {
        // CRITICAL: LP supply is 0 but pool has orphaned value (e.g., returned insurance
        // after all LP holders withdrew). Allowing 1:1 deposits here would let the
        // depositor withdraw the entire orphaned value. Block deposits.
        None
    } else if total_pool_value == 0 {
        // LP tokens exist but pool value is 0 (fully flushed to insurance).
        // Existing holders have a claim on future insurance returns.
        // Allowing deposits would dilute that claim. Block deposits.
        None
    } else {
        // Pro-rata via u128 to prevent overflow. N7: +VIRTUAL_SHARES / +VIRTUAL_ASSETS
        // on both sides of the ratio (see const doc above).
        let lp = (deposit_amount as u128)
            .checked_mul((total_lp_supply as u128).checked_add(VIRTUAL_SHARES)?)?
            .checked_div((total_pool_value as u128).checked_add(VIRTUAL_ASSETS)?)?;
        if lp > u64::MAX as u128 {
            None
        } else {
            Some(lp as u64)
        }
    }
}

/// Calculate collateral for an LP token burn.
///
/// # Arguments
/// * `total_lp_supply` - Current total LP tokens
/// * `total_pool_value` - Current pool value
/// * `lp_amount` - LP tokens being burned
///
/// # Returns
/// * `Some(collateral)` - Collateral to return (rounds DOWN — pool-favoring)
/// * `None` - Division by zero or overflow
///
/// # Invariant
/// `collateral = lp_amount * (pool_value + VIRTUAL_ASSETS) / (lp_supply + VIRTUAL_SHARES)`
/// (N7 virtual-offset, rounded down). Full burn returns ≤ pool_value (never more) —
/// strictly less with the offset applied, since a fraction of the ratio is
/// permanently attributed to the unowned virtual share.
pub fn calc_collateral_for_withdraw(
    total_lp_supply: u64,
    total_pool_value: u64,
    lp_amount: u64,
) -> Option<u64> {
    if total_lp_supply == 0 {
        return None;
    }
    // N7: +VIRTUAL_ASSETS / +VIRTUAL_SHARES on both sides, symmetric with
    // calc_lp_for_deposit above so minting and redeeming use the same offset ratio
    // (asymmetric offsets would leak value in one direction).
    let collateral = (lp_amount as u128)
        .checked_mul((total_pool_value as u128).checked_add(VIRTUAL_ASSETS)?)?
        .checked_div((total_lp_supply as u128).checked_add(VIRTUAL_SHARES)?)?;
    if collateral > u64::MAX as u128 {
        None
    } else {
        Some(collateral as u64)
    }
}

/// Calculate pool value from accounting state.
///
/// # Returns
/// * `Some(value)` if deposited + fees >= withdrawn
/// * `None` if accounting is broken (withdrawn > deposited + fees)
pub fn pool_value(total_deposited: u64, total_withdrawn: u64) -> Option<u64> {
    total_deposited.checked_sub(total_withdrawn)
}

/// Calculate pool value including accrued trading fees (PERC-272).
///
/// # Returns
/// * `Some(value)` if deposited + fees >= withdrawn
/// * `None` if accounting overflow or underflow
pub fn pool_value_with_fees(
    total_deposited: u64,
    total_withdrawn: u64,
    total_fees_earned: u64,
) -> Option<u64> {
    total_deposited
        .checked_sub(total_withdrawn)?
        .checked_add(total_fees_earned)
}

// ═══════════════════════════════════════════════════════════════
// PERC-303: Senior/Junior LP Tranche Math
// ═══════════════════════════════════════════════════════════════

/// Calculate LP tokens for a junior tranche deposit.
///
/// Junior tranche has its own sub-pool: junior_balance / junior_total_lp.
/// First junior depositor gets 1:1, subsequent get pro-rata within junior pool.
///
/// # Returns
/// * `Some(lp_tokens)` to mint
/// * `None` on overflow or blocked state (orphaned value)
pub fn calc_junior_lp_for_deposit(
    junior_total_lp: u64,
    junior_balance: u64,
    deposit_amount: u64,
) -> Option<u64> {
    calc_lp_for_deposit(junior_total_lp, junior_balance, deposit_amount)
}

/// Calculate LP tokens for a senior tranche deposit.
///
/// The senior tranche has its own sub-pool: `senior_balance / senior_total_lp`,
/// where `senior_balance = total_pool_value - effective_junior_balance` and
/// `senior_total_lp = total_lp_supply - junior_total_lp`.
///
/// This MUST price against the same basis the senior WITHDRAW path values against
/// (`calc_senior_collateral_for_withdraw`), so a senior deposit-then-withdraw
/// round-trip cannot profit. Pricing senior deposits at the GLOBAL ratio while
/// redeeming at the senior ratio lets a depositor mint cheap and redeem dear after
/// a junior-absorbed loss, extracting value from existing senior LPs. Delegates to
/// `calc_lp_for_deposit`, inheriting its round-DOWN (pool-favoring) semantics AND
/// its first-depositor / orphaned-value (C9) handling: a true first senior deposit
/// (`senior_total_lp == 0 && senior_balance == 0` — empty pool, or junior-first
/// where junior captures 100% of fees) mints 1:1, while ORPHANED senior value
/// (`senior_total_lp == 0 && senior_balance > 0`, e.g. insurance returned after all
/// senior LP exited) returns `None` so the caller REJECTS the deposit. Minting 1:1
/// against an orphan would let a dust deposit redeem the whole orphaned balance, so
/// the caller MUST NOT special-case `senior_total_lp == 0` into an unconditional
/// 1:1 bootstrap — it defers to this guard, exactly as the non-tranche path does.
///
/// # Returns
/// * `Some(lp_tokens)` to mint (rounds DOWN — pool-favoring, same as junior/global)
/// * `None` on overflow or blocked state (orphaned value)
pub fn calc_senior_lp_for_deposit(
    senior_total_lp: u64,
    senior_balance: u64,
    deposit_amount: u64,
) -> Option<u64> {
    calc_lp_for_deposit(senior_total_lp, senior_balance, deposit_amount)
}

/// Calculate collateral for a junior LP token burn.
///
/// Junior withdrawals are valued against the junior sub-pool only.
/// If junior_balance has been reduced by losses, junior LPs take the hit.
///
/// Last-junior exit (v2.2 Kani review, "N7 residual"): a burn of the WHOLE junior
/// supply (`lp_amount == junior_total_lp`) returns the whole `junior_balance`.
/// The N7 virtual-offset formula `lp * (bal + 1) / (supply + 1)` pays only
/// `bal - (bal - supply) / (supply + 1)` on a full burn whenever `bal > supply`
/// (i.e. once the junior tranche has earned fees), and `process_withdraw` then
/// zeroes `junior_balance`, so the unpaid remainder (up to one junior share price;
/// 500 of 1000 at `supply == 1`) used to fall into `senior_balance()` as a
/// windfall. Paying `junior_balance` exactly can never exceed the junior tranche's
/// own value, and leaves senior's value unchanged. Partial burns keep the N7
/// formula; the junior sub-pool has no dead-share floor of its own unless the pool's
/// genesis deposit was junior (then the dead shares sit in `junior_total_lp`, which
/// therefore never reaches a full burn).
///
/// # Returns
/// * `Some(collateral)` to return (rounds down; exact `junior_balance` on a full burn)
/// * `None` on overflow, zero supply, or `lp_amount > junior_total_lp`
pub fn calc_junior_collateral_for_withdraw(
    junior_total_lp: u64,
    junior_balance: u64,
    lp_amount: u64,
) -> Option<u64> {
    if junior_total_lp == 0 || lp_amount > junior_total_lp {
        return None;
    }
    if lp_amount == junior_total_lp {
        return Some(junior_balance);
    }
    calc_collateral_for_withdraw(junior_total_lp, junior_balance, lp_amount)
}

/// Calculate collateral for a senior LP token burn.
///
/// Senior withdrawals are valued against the senior sub-pool only.
/// senior_balance = total_pool_value - junior_balance.
/// senior_total_lp = total_lp_supply - junior_total_lp.
///
/// On v5 neither sub-pool takes a loss: tranches exist only on FEE_ONLY pools, which never
/// deploy into insurance, so `total_flushed` stays 0 and `distribute_loss` has no loss to apply.
///
/// # Returns
/// * `Some(collateral)` to return (rounds down)
/// * `None` on overflow or zero senior supply
pub fn calc_senior_collateral_for_withdraw(
    senior_total_lp: u64,
    senior_balance: u64,
    lp_amount: u64,
) -> Option<u64> {
    calc_collateral_for_withdraw(senior_total_lp, senior_balance, lp_amount)
}

/// Distribute a loss across tranches. Junior absorbs first.
///
/// # Returns
/// (junior_loss, senior_loss)
/// Invariant: junior_loss + senior_loss == loss_amount (unless capped at total).
pub fn distribute_loss(junior_balance: u64, senior_balance: u64, loss_amount: u64) -> (u64, u64) {
    let total = junior_balance.saturating_add(senior_balance);
    let capped_loss = loss_amount.min(total);

    if capped_loss <= junior_balance {
        // Junior absorbs all
        (capped_loss, 0)
    } else {
        // Junior wiped, remainder hits senior
        let senior_loss = capped_loss.saturating_sub(junior_balance);
        (junior_balance, senior_loss)
    }
}

/// Distribute fee income across tranches using junior multiplier.
///
/// Junior gets: fee * (junior_share * junior_mult_bps / 10_000) / weighted_total
/// Senior gets: remainder
///
/// # Arguments
/// * `junior_balance` - Junior tranche balance
/// * `senior_balance` - Senior tranche balance
/// * `junior_fee_mult_bps` - Junior fee multiplier (20000 = 2x)
/// * `total_fee` - Total fee to distribute
///
/// # Returns
/// (junior_fee, senior_fee) — guaranteed to sum to <= total_fee
pub fn distribute_fees(
    junior_balance: u64,
    senior_balance: u64,
    junior_fee_mult_bps: u16,
    total_fee: u64,
) -> (u64, u64) {
    if total_fee == 0 {
        return (0, 0);
    }
    let total_balance = junior_balance as u128 + senior_balance as u128;
    if total_balance == 0 {
        return (0, 0);
    }

    // Weighted shares: junior weight = junior_balance * mult, senior weight = senior_balance * 10_000
    let junior_weight = (junior_balance as u128) * (junior_fee_mult_bps as u128);
    let senior_weight = (senior_balance as u128) * 10_000u128;
    let total_weight = junior_weight + senior_weight;

    if total_weight == 0 {
        return (0, 0);
    }

    // `total_fee as u128` is at most 2^64.
    // `junior_weight` is at most u64::MAX * 50_000 ≈ 2^80 (junior_fee_mult_bps capped at 50_000).
    // Their product can reach 2^144 which overflows u128 (max 2^128).
    //
    // FINDING-7: The previous >>24 shift fallback introduced a ratio error because shifting
    // both numerator weight and denominator weight by the same amount is only exact when the
    // shift divides both evenly — otherwise truncation of the low bits creates a systematic
    // bias. Use exact integer arithmetic instead:
    //
    //   junior_fee = total_fee / total_weight * junior_weight
    //              + (total_fee % total_weight) * junior_weight / total_weight
    //
    // This identity is exact for integer division and never overflows because:
    //   - `total_fee / total_weight` is at most total_fee (≤ 2^64)
    //   - `(total_fee % total_weight)` < total_weight, so the second term's product is
    //     at most (total_weight - 1) * junior_weight < total_weight * total_weight ≤ 2^160
    //     — which still overflows if we use u128 naively for the remainder term.
    //
    // Simplest safe approach that fits in u128:
    //   Divide junior_weight by gcd(junior_weight, total_weight) first, then multiply.
    //   After reduction junior_weight_reduced ≤ total_weight_reduced, and
    //   total_fee * junior_weight_reduced ≤ 2^64 * 2^128 — still too big.
    //
    // The correct approach: split total_fee into quotient and remainder relative to
    // total_weight, then handle each part separately. Both parts fit in u128.
    let junior_fee_u128 = if let Some(product) = (total_fee as u128).checked_mul(junior_weight) {
        product / total_weight
    } else {
        // Exact two-part formula — no ratio error, no overflow:
        //   floor(total_fee * junior_weight / total_weight)
        //   = (total_fee / total_weight) * junior_weight
        //   + (total_fee % total_weight) * junior_weight / total_weight
        //
        // Part 1: (total_fee / total_weight) * junior_weight
        //   total_fee / total_weight ≤ total_fee ≤ u64::MAX → fits u128, product fits u128.
        // Part 2: (total_fee % total_weight) * junior_weight / total_weight
        //   total_fee % total_weight < total_weight ≤ junior_weight + senior_weight
        //   junior_weight ≤ u64::MAX * 50_000 < 2^80
        //   product < total_weight * junior_weight ≤ (2^81) * (2^80) = 2^161 → overflows u128.
        //
        // Handle part 2 by reducing junior_weight / total_weight to lowest terms first.
        // After dividing by gcd, the reduced denominator fits u128 multiplication safely
        // only if the gcd is large. As a guaranteed safe fallback when the product still
        // won't fit (very unlikely in practice), clamp to total_fee.
        let q = (total_fee as u128) / total_weight;
        let r = (total_fee as u128) % total_weight;
        let part1 = q * junior_weight; // q ≤ 2^64, junior_weight ≤ 2^80 → fits u128
                                       // part2 = floor(r * junior_weight / total_weight). r < total_weight ≤ ~2^81 and
                                       // junior_weight ≤ ~2^80, so r * junior_weight (~2^161) overflows u128. The previous
                                       // `unwrap_or(total_fee)` fallback on that overflow handed junior 100% of the fee
                                       // (0% to the protected senior tranche) — see #120. Use an exact, overflow-safe
                                       // 256-bit mul-div instead. The true result is < junior_weight ≤ ~2^80, so it fits.
        let part2 = mul_div_floor(r, junior_weight, total_weight);
        part1.saturating_add(part2)
    };
    // Clamp to total_fee (should always hold since junior_weight <= total_weight)
    let junior_fee = junior_fee_u128.min(total_fee as u128) as u64;
    let senior_fee = total_fee.saturating_sub(junior_fee); // remainder to senior

    (junior_fee, senior_fee)
}

/// Exact `floor(a * b / d)` for u128 operands, overflow-safe even when `a * b`
/// exceeds u128. Requires `d != 0` and the true quotient to fit in u128 (callers
/// guarantee this: here `b <= d`, so the quotient is `<= a`). Used by
/// `distribute_fees` so the fee split is correct at extreme balances/fee values
/// where the naive `a * b` overflows (#120).
fn mul_div_floor(a: u128, b: u128, d: u128) -> u128 {
    // Fast path: the product fits in u128.
    if let Some(p) = a.checked_mul(b) {
        return p / d;
    }
    // Slow path: form the full 256-bit product a*b = hi*2^128 + lo via 64-bit limbs,
    // then long-divide (hi:lo) by d bit by bit.
    let mask = u64::MAX as u128;
    let (a0, a1) = (a & mask, a >> 64);
    let (b0, b1) = (b & mask, b >> 64);
    let m0 = a0 * b0; // each < 2^128
    let m1 = a0 * b1;
    let m2 = a1 * b0;
    let m3 = a1 * b1;
    // mid = m1 + m2 (the cross terms), tracking the carry bit that overflows u128.
    let (mid, mid_carry) = {
        let (s, c) = m1.overflowing_add(m2);
        (s, c as u128)
    };
    // lo = m0 + (mid_low << 64); carry + mid_high + mid_carry + m3 go to hi.
    let (lo, c1) = m0.overflowing_add(mid << 64);
    let hi = m3 + (mid >> 64) + (mid_carry << 64) + (c1 as u128);
    // Long division of (hi:lo) by d. The quotient fits u128 because the true result
    // is <= a; bits at positions >= 128 are therefore always 0.
    let mut rem: u128 = 0;
    let mut quo: u128 = 0;
    let mut i: u32 = 256;
    while i > 0 {
        i -= 1;
        let bit = if i >= 128 {
            (hi >> (i - 128)) & 1
        } else {
            (lo >> i) & 1
        };
        let rem_top = rem >> 127; // bit shifted out of the 128-bit rem below
        rem = (rem << 1) | bit;
        // Compare the true remainder (rem_top:rem) against d; reduce if >=.
        if rem_top == 1 || rem >= d {
            rem = rem.wrapping_sub(d);
            if i < 128 {
                quo |= 1u128 << i;
            }
        }
    }
    quo
}

/// Check senior never loses while junior is positive.
///
/// Given initial senior balance and post-loss senior balance,
/// returns true if senior is protected (no loss while junior > 0).
pub fn senior_protected(junior_balance: u64, _senior_balance: u64, loss_amount: u64) -> bool {
    // If loss <= junior_balance, senior takes zero loss
    loss_amount <= junior_balance
}

// ═══════════════════════════════════════════════════════════════
// PERC-313: High-Water Mark Protection Math
// ═══════════════════════════════════════════════════════════════

/// PERC-313: Calculate the high-water mark floor value.
///
/// `floor = epoch_high_water_tvl * hwm_floor_bps / 10_000`
///
/// Returns `Some(floor)` or `None` on overflow.
/// Uses u128 intermediate to prevent overflow for large TVL values.
pub fn hwm_floor(epoch_high_water_tvl: u64, hwm_floor_bps: u16) -> Option<u64> {
    let floor = (epoch_high_water_tvl as u128)
        .checked_mul(hwm_floor_bps as u128)?
        .checked_div(10_000)?;
    if floor > u64::MAX as u128 {
        None
    } else {
        Some(floor as u64)
    }
}

/// PERC-313: Check whether a withdrawal is allowed under HWM protection.
///
/// Returns `true` if the withdrawal is allowed (post-withdrawal TVL >= floor).
/// Returns `false` if it would push TVL below the HWM floor.
pub fn hwm_withdrawal_allowed(
    post_withdrawal_tvl: u64,
    epoch_high_water_tvl: u64,
    hwm_floor_bps: u16,
) -> bool {
    match hwm_floor(epoch_high_water_tvl, hwm_floor_bps) {
        Some(floor) => post_withdrawal_tvl >= floor,
        None => false, // overflow → conservative deny
    }
}

// #200: `flush_available()` removed. It was dead code (no production callers) and
// buggy (omitted total_returned + used saturating arithmetic that could mask an
// accounting error). The live FlushToInsurance path computes available capacity via
// StakePool::total_pool_value() (i128-widened, total_returned- and
// realized_junior_loss-aware) — see process_flush_to_insurance / #202.

/// #290 — mode-0 fee attribution (pure; used by `processor::accrue_fees_inner`).
///
/// Inputs: the vault `surplus` over `total_pool_value()`, the wrapper's cumulative
/// tag-87 payout counter `wrapper_paid`, and the pool's attribution `cursor` plus
/// its `armed` flag. Returns `(cursor', attributable)`: the cursor to store
/// (always armed afterwards) and the amount of surplus that may be booked as fees.
/// The caller advances `cursor'` by whatever it actually books (at most
/// `attributable`).
///
/// - Armed: `attributable = min(surplus, wrapper_paid - cursor)`, and the cursor is
///   unchanged. The subtraction saturates, so a counter below the cursor attributes
///   nothing.
/// - Un-armed (pool created before #290; the cursor bytes hold a stale snapshot):
///   the cursor is re-based to `wrapper_paid - min(surplus, wrapper_paid)`. The
///   first accrual therefore books what the legacy code would have booked, capped
///   at the wrapper's lifetime payouts.
///
/// `None` only if a re-based cursor does not fit in u64. That needs more than
/// u64::MAX atoms of lifetime payouts, which is unreachable for an SPL token.
pub fn mode0_attributable_fees(
    surplus: u64,
    wrapper_paid: u128,
    cursor: u64,
    armed: bool,
) -> Option<(u64, u64)> {
    let cursor = if armed {
        cursor
    } else {
        let credit_now = (surplus as u128).min(wrapper_paid);
        u64::try_from(wrapper_paid - credit_now).ok()?
    };
    let unbooked = wrapper_paid.saturating_sub(cursor as u128);
    // min(surplus, unbooked) <= surplus <= u64::MAX, so the narrowing is lossless.
    let attributable = (surplus as u128).min(unbooked) as u64;
    Some((cursor, attributable))
}

/// F3 (fee-flow audit 2026-09-29) — the pool has at least one REAL LP share.
///
/// `total_lp_supply` counts the N7 `MINIMUM_LIQUIDITY` dead shares, which are never
/// SPL-minted to anyone and can never be redeemed (see `state::MINIMUM_LIQUIDITY`).
/// Once every real staker has exited, the counter settles at exactly that floor.
/// Fees booked in that state are credited pro rata to the dead shares only, so they
/// are permanently unredeemable, and the inflated share price is simply charged to the
/// next depositor. Fee accrual is therefore allowed only ABOVE the floor. Mirrors the
/// wrapper LP vault's `total_lp_shares_outstanding <= LP_VAULT_MINIMUM_LIQUIDITY`
/// refusal.
///
/// R-1 (2026-10-09): this is the SINGLE-floor rule. It is exact for non-tranche and
/// legacy pools only; a tranche pool can hold one floor per sub-pool, so every
/// production gate calls `StakePool::has_real_lp_holders` (per-sub-pool, exact) instead.
pub fn has_real_lp_holders(total_lp_supply: u64) -> bool {
    total_lp_supply > crate::state::MINIMUM_LIQUIDITY
}

/// F-9 — split a terminal vault surplus into `(to_returned, to_fees)`.
///
/// - `to_returned = min(surplus, wrapper_recoverable)`: stakers' own flushed
///   principal, booked like a tag-23 recovery.
/// - `to_fees = surplus - to_returned` when real LP holders exist, else 0 (F3: it
///   stays in the vault unbooked rather than going to the dead shares).
///
/// Always `to_returned + to_fees <= surplus` and `to_returned <= wrapper_recoverable`,
/// with equality to `surplus` whenever `real_holders`. Kani:
/// `kani_f9_terminal_split_conserves_surplus`.
pub fn terminal_recovery_split(
    surplus: u64,
    wrapper_recoverable: u64,
    real_holders: bool,
) -> (u64, u64) {
    let to_returned = surplus.min(wrapper_recoverable);
    // Cannot underflow: to_returned <= surplus by construction.
    let rest = surplus.saturating_sub(to_returned);
    let to_fees = if real_holders { rest } else { 0 };
    (to_returned, to_fees)
}

/// F-9 — CPI conservation check for the terminal `WithdrawInsurance` (tag 41)
/// CPI. The pool vault must have grown by EXACTLY the requested amount: the wrapper
/// released `requested` atoms, and all of them landed in `pool.vault`. Any other
/// delta (short, long, or a balance that went down) fails closed.
pub fn terminal_cpi_delta_ok(before: u64, after: u64, requested: u64) -> bool {
    after.checked_sub(before) == Some(requested)
}

/// CLOSE-OUT RULE (Khubair 2026-10-14 12:55, confirmed 13:36 and 19:35; every v5 risk mode).
///
/// At a market's close the creator gets back the insurance seed recorded at bind if it is
/// intact, else what is left of it, and never more; everything else goes to the stakers.
///
/// Returns the creator's share of THIS settlement's `surplus` (vault balance above the booked
/// pool value):
///
/// ```text
/// entitled = min(seed, creator_class_released)   // FIRST_LOSS on the wrapper units ledger
///          = seed                                // FEE_ONLY, or FIRST_LOSS never unitised
/// share    = min(surplus, entitled - forwarded)  // saturating; forwarded = paid so far
/// ```
///
/// * `seed`: the creator's insurance seed recorded at `BindInsuranceAuthority` (0 = none).
/// * `forwarded`: every atom this pool has already sent to the creator (all counters).
/// * `creator_class_released`: `Some(InsuranceUnitsV20::creator_paid_to_stake_atoms)` when
///   the market's insurance is unitised (FIRST_LOSS): the value of the creator-class units the
///   wrapper has released into the pool vault so far. That is "what is left of" the seed after
///   the pro-rata losses the wrapper's unit ledger charged to the creator class; capping it at
///   the seed sends the growth on creator units to the stakers. `None` when the whole fund is
///   creator class (FEE_ONLY holds no units; a never-unitised FIRST_LOSS market).
///
/// Properties (Kani `kani_closeout_*`, proptests `closeout_*`): `share <= surplus`;
/// cumulative `forwarded + share <= seed` (so the creator can never get more than the seed,
/// whatever the rounding, the number of partial calls or the staker count); and over any
/// sequence of settlements the creator's total is exactly `min(seed, total released)`
/// (FEE_ONLY), or `min(seed, creator class released)` (unitised FIRST_LOSS).
pub fn closeout_creator_share(
    surplus: u64,
    seed: u64,
    forwarded: u64,
    creator_class_released: Option<u64>,
) -> u64 {
    let entitled = match creator_class_released {
        Some(released) => seed.min(released),
        None => seed,
    };
    surplus.min(entitled.saturating_sub(forwarded))
}

/// CLOSE-OUT RULE, M-1 / M-1b (security reviews 2026-10-14): the creator's seed measured at bind
/// = the creator's OWN money in the fund the pool takes custody of, i.e. what asset 0's insurance
/// authority could withdraw at that moment (a conservative lower bound of the wrapper's
/// `market_insurance_withdraw_capacity_view(group, 0)`):
///
/// ```text
/// seed = min(asset0_budget - reserved, insurance - reserved, vault) - net_deployed   (saturating, u64)
/// ```
///
/// * `asset0_budget`: ASSET 0's own remaining budget (its two domains), never the group-wide
///   total (M-1b: another asset's budget belongs to that asset's authority, which the bind does not
///   take over). The budget excludes by construction every other party's claim inside
///   `insurance`: protocol / LP / staker-reserve / creator fee legs and unrouted rent.
/// * `reserved`: the GLOBAL reserved source credit, subtracted from the budget too. The wrapper
///   subtracts each domain's own reservation (<= the global total), so this never over-counts.
/// * `vault`: the wrapper caps every withdrawal at the engine vault.
/// * The hidden K/F loss reservation is not computed here: the bind refuses while asset 0 has a
///   stale cohort (then the reservation is exactly 0, engine `kernel_kf_hidden_loss_bound`).
/// * `net_deployed`: staker principal deployed and not recovered (0 at a pre-freeze bind; on a born-frozen
///   market a FIRST_LOSS sync may deploy before the bind, so it is subtracted, authfreeze r3).
///
/// Always `seed <= asset0_budget`, `seed <= insurance - reserved`, `seed <= vault`.
/// Kani: `kani_closeout_seed_at_bind_excludes_claims`.
pub fn creator_seed_at_bind(
    insurance: u128,
    vault: u128,
    credit_reserved: u128,
    asset0_budget: u128,
    net_deployed: u64,
) -> u64 {
    let own = asset0_budget
        .saturating_sub(credit_reserved)
        .min(insurance.saturating_sub(credit_reserved))
        .min(vault);
    u64::try_from(own)
        .unwrap_or(u64::MAX)
        .saturating_sub(net_deployed)
}

/// CLOSE-OUT RULE: split one settlement's `surplus` into `(creator, stakers, unclaimed)`.
///
/// * `creator = closeout_creator_share(..)`;
/// * the rest goes to the stakers (booked to the pool, so LP-share holders split it pro rata)
///   when real stakers exist;
/// * with NO real staker the rest is `unclaimed`: it is left unbooked in `pool.vault` and
///   recorded (`StakePool::terminal_unclaimed_atoms`). The stake program has no protocol /
///   treasury token destination, and booking it would hand it to the dead shares (stranded
///   for ever); it never goes to the creator beyond the seed.
///
/// Always `creator + stakers + unclaimed == surplus` (to the atom) and `stakers == 0 ||
/// unclaimed == 0`.
pub fn closeout_split(
    surplus: u64,
    seed: u64,
    forwarded: u64,
    creator_class_released: Option<u64>,
    real_stakers: bool,
) -> (u64, u64, u64) {
    let creator = closeout_creator_share(surplus, seed, forwarded, creator_class_released);
    // Cannot underflow: creator <= surplus by construction.
    let rest = surplus - creator;
    if real_stakers {
        (creator, rest, 0)
    } else {
        (creator, 0, rest)
    }
}

/// D8 / stake #318 (M-3), MARK-TO-CLOSE: the close-out growth that is pending for the stakers
/// but not yet in `total_pool_value()`: exactly the `stakers` part of [`closeout_split`] over the
/// surplus the close-out WILL see.
///
/// * `unbooked`: the legitimate unbooked vault surplus tag 29 will split too. The deposit caller
///   passes the S2 backlog capped at the vault surplus, never a raw donation (#290; see
///   `processor::pending_closeout_growth_for_deposit`).
/// * `creator_class_pending`: the creator-class fund the wrapper has yet to pay into the vault
///   at terminal (FEE_ONLY: the insurance authority's withdrawable capacity; unitised
///   FIRST_LOSS: the value of the creator-class units). The stake class is NOT included: it is
///   already in the FIRST_LOSS pool value as deployed units.
/// * `seed`, `forwarded`, `creator_class_released`: as [`closeout_creator_share`]; for a
///   unitised FIRST_LOSS pool `creator_class_released` must already include
///   `creator_class_pending` (what the wrapper will have released by then).
///
/// A deposit priced at `total_pool_value() + pending_closeout_growth(..)` buys exactly the LP
/// its collateral is worth once the close-out books the growth, so a deposit placed just before
/// a predictable resolve cannot capture the growth of the incumbents. Always `<= unbooked +
/// creator_class_pending` and `0` when the creator's entitlement absorbs everything.
/// Kani (verified, 31 checks, 2 covers): `kani_d8_pending_growth_equals_closeout_stakers_part`.
pub fn pending_closeout_growth(
    unbooked: u64,
    creator_class_pending: u64,
    seed: u64,
    forwarded: u64,
    creator_class_released: Option<u64>,
) -> u64 {
    let total = unbooked.saturating_add(creator_class_pending);
    let (_creator, stakers, _unclaimed) =
        closeout_split(total, seed, forwarded, creator_class_released, true);
    stakers
}

/// D8 / stake #318 (M-3), MATURITY GATE (`state::MATURITY_GATE_SLOTS`): the haircut a withdrawal
/// takes on the part of its burn that is YOUNG LP, i.e. minted within the gate of the market's
/// terminal. Young LP does not share in the close-out surplus: it is paid at most what it cost.
///
/// * `young` = `(young_lp, young_cost, young_slot)`: the deposit record's young tranche;
/// * `lp_amount`: the record's total LP; `lp_burn`: this withdrawal; `payout`: the pro-rata
///   collateral the pool would pay for `lp_burn`;
/// * `terminal_slot`: the market's `resolved_slot` (`None` = not terminal / unknown: no haircut).
///
/// The record's mature LP is burned first (the user's choice is never worse for it). Returns
/// `(haircut, young_burned, cost_burned)`: the caller pays `payout - haircut`, leaves the haircut
/// in the pool (its price rises for everyone who stays: the surplus the young LP may not take),
/// and removes `young_burned` / `cost_burned` from the record's young tranche.
/// Properties (exhaustive small-grid test `d8_maturity_haircut_bounds_exhaustive_grid`; a Kani
/// harness over the u128 multiply/divide did not terminate): `haircut <= payout`; `0` unless young LP is
/// burned inside the gate; `payout - haircut >= min(payout, cost share)` of the young part, so
/// only the surplus above cost is withheld and a loss is still borne in full.
pub fn maturity_haircut(
    young: (u64, u64, u64),
    lp_amount: u64,
    lp_burn: u64,
    payout: u64,
    terminal_slot: Option<u64>,
    gate_slots: u64,
) -> (u64, u64, u64) {
    let (young_lp, young_cost, young_slot) = young;
    let young = young_lp.min(lp_amount);
    if young == 0 || lp_burn == 0 {
        return (0, 0, 0);
    }
    let mature = lp_amount - young;
    let young_burned = lp_burn.saturating_sub(mature).min(young);
    if young_burned == 0 {
        return (0, 0, 0);
    }
    let cost_burned = (young_cost as u128 * young_burned as u128 / young_lp as u128) as u64;
    let is_young = match terminal_slot {
        Some(t) => young_slot.saturating_add(gate_slots) > t,
        None => false,
    };
    if !is_young {
        return (0, young_burned, cost_burned);
    }
    // payout attributable to the young part of the burn (floor), capped at its cost.
    let value_part = (payout as u128 * young_burned as u128 / lp_burn as u128) as u64;
    (value_part.saturating_sub(cost_burned), young_burned, cost_burned)
}

// ════════════════════════════════════════════════════════════════════════════
// v5 (Phase 4 item 6): first-loss deployment into the wrapper's insurance.
// ════════════════════════════════════════════════════════════════════════════

/// Value of this pool's stake-class insurance units: `floor(units_stake * I / U)`,
/// at whichever reading the caller passes (ENTRY = the wrapper's mint reading for
/// deposits, EXIT = the free reading for withdrawals and the sync). 0 when `U == 0`.
/// `None` = overflow or a value beyond u64 (fail closed).
pub fn deployed_value(units_stake: u128, units_total: u128, insurance: u128) -> Option<u64> {
    if units_total == 0 {
        return Some(0);
    }
    if units_stake > units_total {
        return None;
    }
    let v = units_stake.checked_mul(insurance)? / units_total;
    u64::try_from(v).ok()
}

/// S-1: the stake units a top-up of `a` atoms must mint at the wrapper's entry reading, as the
/// wrapper computes them (`p4_rescue_ins::ins_units_for_topup`): `floor(a * U / I_mint)`, 1:1 at
/// genesis (`U == 0`) and after the wrapper's reset (`U > 0`, `I_mint == 0`). `None` = overflow.
pub fn expected_topup_units(a: u64, units_total: u128, insurance_mint: u128) -> Option<u128> {
    if units_total == 0 || insurance_mint == 0 {
        return Some(a as u128);
    }
    (a as u128).checked_mul(units_total).map(|p| p / insurance_mint)
}

/// S-1: the stake units a recovery of `r` atoms must burn at the wrapper's exit reading:
/// `ceil(r * U / I_free)` (`p4_rescue_ins::ins_units_to_burn`). `None` = nothing withdrawable,
/// `r > I_free`, or overflow.
pub fn expected_recover_burn(r: u64, units_total: u128, insurance_free: u128) -> Option<u128> {
    if units_total == 0 || insurance_free == 0 || (r as u128) > insurance_free {
        return None;
    }
    let p = (r as u128).checked_mul(units_total)?;
    Some(p.div_ceil(insurance_free))
}

/// v5 pool value: the vault-resident booked value (`total_pool_value()`, which
/// already subtracts every deployed atom through `total_flushed`) plus the market
/// value of the deployed units.
pub fn pool_value_v5(liquid: u64, deployed: u64) -> Option<u64> {
    liquid.checked_add(deployed)
}

/// One sync's action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncAction {
    None,
    /// PDA-signed insurance top-up of this many atoms (vault -> wrapper insurance).
    TopUp(u64),
    /// Live insurance withdrawal of this many atoms (wrapper insurance -> vault).
    Recover(u64),
}

fn bps_of(x: u64, bps: u16) -> u64 {
    ((x as u128) * (bps as u128) / 10_000) as u64
}

fn bps_of_ceil(x: u64, bps: u16) -> u64 {
    ((x as u128) * (bps as u128)).div_ceil(10_000) as u64
}

/// `SyncInsuranceDeployment` plan (I-S4). With `V = liquid + deployed`,
/// `target = floor(V * target_bps)`, `h = floor(V * hysteresis_bps)`,
/// `buffer = ceil(V * buffer_bps)`:
/// * `deployed + h < target`: top up `min(target - deployed, liquid - buffer)`
///   (never below the liquid buffer, never above the target);
/// * `deployed > target + h`: recover `deployed - target`;
/// * otherwise nothing.
///
/// Kani `kani_s3_sync_bounded_by_target_and_buffer`: after a top-up `deployed' <= target`
/// and `liquid' >= buffer`; after a recovery `deployed' == target`.
pub fn sync_plan(
    liquid: u64,
    deployed: u64,
    target_bps: u16,
    buffer_bps: u16,
    hysteresis_bps: u16,
) -> Option<SyncAction> {
    if target_bps > 10_000 || buffer_bps > 10_000 || hysteresis_bps > 10_000 {
        return None;
    }
    let v = liquid.checked_add(deployed)?;
    let target = bps_of(v, target_bps);
    let h = bps_of(v, hysteresis_bps);
    let buffer = bps_of_ceil(v, buffer_bps);
    if deployed.saturating_add(h) < target {
        let room = target - deployed;
        let spare = liquid.saturating_sub(buffer);
        let a = room.min(spare);
        return Some(if a == 0 { SyncAction::None } else { SyncAction::TopUp(a) });
    }
    if deployed > target.saturating_add(h) {
        return Some(SyncAction::Recover(deployed - target));
    }
    Some(SyncAction::None)
}

/// A first-loss withdrawal is paid from the vault: it may never exceed the
/// liquid booked value (the deployed part waits for a sync recovery, which the
/// wrapper only allows on a healthy market — disclosed in the risk text).
pub fn liquid_withdrawal_ok(withdrawal: u64, liquid: u64, vault_balance: u64) -> bool {
    withdrawal <= liquid && withdrawal <= vault_balance
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── F-9: terminal insurance recovery split / CPI delta ──

    #[test]
    fn test_f9_terminal_split() {
        // All principal: surplus fits inside what stakers flushed.
        assert_eq!(terminal_recovery_split(300, 500, true), (300, 0));
        // Principal first, remainder is fees.
        assert_eq!(terminal_recovery_split(800, 500, true), (500, 300));
        // Nothing flushed: all fees.
        assert_eq!(terminal_recovery_split(5_000_000, 0, true), (0, 5_000_000));
        // Dead shares only: principal still booked, fee remainder left unbooked.
        assert_eq!(terminal_recovery_split(800, 500, false), (500, 0));
        assert_eq!(terminal_recovery_split(0, 500, true), (0, 0));
        assert_eq!(
            terminal_recovery_split(u64::MAX, u64::MAX, true),
            (u64::MAX, 0)
        );
    }

    /// CLOSE-OUT RULE (2026-10-14). NEGATIVE CONTROL: the f372fa2 rule (creator takes the whole
    /// surplus when no real staker / never deployed; FEE_ONLY creator takes all) gives 7_600 /
    /// 7_000_000 in the "zero stakers" and "growth" rows below.
    #[test]
    fn test_closeout_creator_share() {
        // Seed intact, fund grew 5M -> 7M: creator exactly 5M, growth 2M to stakers.
        assert_eq!(closeout_creator_share(7_000_000, 5_000_000, 0, None), 5_000_000);
        assert_eq!(closeout_split(7_000_000, 5_000_000, 0, None, true), (5_000_000, 2_000_000, 0));
        // Fund below the seed: creator gets what is left, stakers 0.
        assert_eq!(closeout_split(3_000_000, 5_000_000, 0, None, true), (3_000_000, 0, 0));
        // Zero real stakers: creator still capped at the seed; the rest is unclaimed.
        assert_eq!(closeout_split(7_600, 5_000, 0, None, false), (5_000, 0, 2_600));
        // No seed recorded (pre-build pool): creator nothing.
        assert_eq!(closeout_split(7_600, 0, 0, None, false), (0, 0, 7_600));
        assert_eq!(closeout_split(7_600, 0, 0, None, true), (0, 7_600, 0));
        // Partial calls: 3M then 4M against a 5M seed -> 3M + 2M, never more.
        let c1 = closeout_creator_share(3_000_000, 5_000_000, 0, None);
        let c2 = closeout_creator_share(4_000_000, 5_000_000, c1, None);
        assert_eq!((c1, c2), (3_000_000, 2_000_000));
        assert_eq!(closeout_creator_share(u64::MAX, 5_000_000, 5_000_000, None), 0);
        assert_eq!(closeout_creator_share(u64::MAX, 5_000_000, u64::MAX, None), 0);
        // Unitised FIRST_LOSS: the creator class released caps it (pro-rata loss on creator
        // units = what is left of the seed), and growth on creator units is not the creator's.
        assert_eq!(closeout_creator_share(9_000_000, 5_000_000, 0, Some(4_000_000)), 4_000_000);
        assert_eq!(closeout_creator_share(9_000_000, 5_000_000, 0, Some(6_000_000)), 5_000_000);
        assert_eq!(closeout_creator_share(9_000_000, 5_000_000, 0, Some(0)), 0);
        assert_eq!(closeout_creator_share(1, 5_000_000, 0, Some(6_000_000)), 1);
        assert_eq!(closeout_split(u64::MAX, u64::MAX, 0, None, true), (u64::MAX, 0, 0));
    }

    #[test]
    fn test_f9_terminal_cpi_delta() {
        assert!(terminal_cpi_delta_ok(10, 15, 5));
        assert!(!terminal_cpi_delta_ok(10, 14, 5), "short delivery");
        assert!(!terminal_cpi_delta_ok(10, 16, 5), "over delivery");
        assert!(!terminal_cpi_delta_ok(10, 9, 0), "balance went down");
        assert!(terminal_cpi_delta_ok(0, u64::MAX, u64::MAX));
    }

    // ── F3: dead-share-only accrual guard ──

    #[test]
    fn test_f3_has_real_lp_holders_boundary() {
        let m = crate::state::MINIMUM_LIQUIDITY;
        assert!(!has_real_lp_holders(0));
        assert!(!has_real_lp_holders(1));
        assert!(!has_real_lp_holders(m - 1));
        assert!(
            !has_real_lp_holders(m),
            "only the dead shares: no real holder"
        );
        assert!(has_real_lp_holders(m + 1), "one real share above the floor");
        assert!(has_real_lp_holders(u64::MAX));
    }

    // ── #290 mode-0 fee attribution ──

    #[test]
    fn test_290_armed_books_only_unbooked_wrapper_payouts() {
        // Donation only: counter == cursor, so nothing is attributable.
        assert_eq!(
            mode0_attributable_fees(100_000_000, 5_000, 5_000, true),
            Some((5_000, 0))
        );
        // Payout of 7_777 on top of a 100M donation: exactly the payout.
        assert_eq!(
            mode0_attributable_fees(100_007_777, 12_777, 5_000, true),
            Some((5_000, 7_777))
        );
        // Surplus smaller than unbooked (not all payouts in the vault yet).
        assert_eq!(mode0_attributable_fees(10, 1_000, 0, true), Some((0, 10)));
        // Counter below cursor attributes nothing (saturating).
        assert_eq!(mode0_attributable_fees(10, 5, 9, true), Some((9, 0)));
    }

    #[test]
    fn test_290_unarmed_rebases_stale_snapshot() {
        // Legacy pool: stale snapshot ignored; books min(surplus, paid) once.
        assert_eq!(
            mode0_attributable_fees(5_000, 5_000, 987_654_321, false),
            Some((0, 5_000))
        );
        assert_eq!(
            mode0_attributable_fees(9_000, 5_000, 1, false),
            Some((0, 5_000))
        );
        assert_eq!(
            mode0_attributable_fees(2_000, 5_000, 1, false),
            Some((3_000, 2_000))
        );
        // Fresh pool before any payout: donation credits nothing.
        assert_eq!(
            mode0_attributable_fees(1_000_000, 0, 0, false),
            Some((0, 0))
        );
        // Unreachable u64 overflow of a re-based cursor fails closed.
        assert_eq!(
            mode0_attributable_fees(0, u64::MAX as u128 + 1, 0, false),
            None
        );
    }

    // ── Basic Behavior ──

    #[test]
    fn test_first_depositor() {
        assert_eq!(calc_lp_for_deposit(0, 0, 1_000_000), Some(1_000_000));
    }

    #[test]
    fn test_pro_rata() {
        assert_eq!(
            calc_lp_for_deposit(1_000_000, 1_000_000, 500_000),
            Some(500_000)
        );
    }

    #[test]
    fn test_withdraw_proportional() {
        assert_eq!(
            calc_collateral_for_withdraw(2_000_000, 2_000_000, 1_000_000),
            Some(1_000_000)
        );
    }

    #[test]
    fn test_rounding_down() {
        assert_eq!(calc_lp_for_deposit(999_999, 1_000_000, 1), Some(0));
    }

    #[test]
    fn test_zero_supply_withdraw_none() {
        assert_eq!(calc_collateral_for_withdraw(0, 100, 10), None);
    }

    // ── Conservation ──

    #[test]
    fn test_roundtrip_no_profit() {
        // Deposit 1000 into pool with 5000 supply / 10000 value
        let lp = calc_lp_for_deposit(5_000, 10_000, 1_000).unwrap();
        assert_eq!(lp, 500); // 1000 * (5000+1) / (10000+1) = 500.05 -> 500 (offset negligible here)

        // Withdraw those LP tokens from updated pool. N7: the VIRTUAL_SHARES/
        // VIRTUAL_ASSETS=1 offset makes this round pool-favoring by exactly 1 unit
        // versus the pre-N7 exact 2:1 roundtrip (500 * (11000+1)/(5500+1) = 999.99..
        // -> floor 999, not 1000) — the offset's entire purpose is to make every
        // withdrawal retain an epsilon in the pool rather than return it exactly,
        // which is what defeats the donation/inflation attack. Not a profit either
        // way (999 <= 1000 deposited), just slightly more conservative than before.
        let back = calc_collateral_for_withdraw(5_500, 11_000, 500).unwrap();
        assert_eq!(back, 999);
        assert!(
            back <= 1_000,
            "N7 offset must never let a withdrawal profit"
        );
    }

    #[test]
    fn test_roundtrip_with_rounding_loss() {
        // Deposit 7 into pool with 3 supply / 10 value → lp = 7*3/10 = 2
        let lp = calc_lp_for_deposit(3, 10, 7).unwrap();
        assert_eq!(lp, 2);

        // Withdraw 2 LP from pool (5 supply, 17 value) → col = 2*17/5 = 6
        let back = calc_collateral_for_withdraw(5, 17, 2).unwrap();
        assert_eq!(back, 6);
        assert!(back <= 7); // Can't profit
    }

    #[test]
    fn test_two_depositors_conservation() {
        // A deposits 100 (first depositor, 1:1)
        let a_lp = calc_lp_for_deposit(0, 0, 100).unwrap();
        assert_eq!(a_lp, 100);

        // B deposits 50
        let b_lp = calc_lp_for_deposit(100, 100, 50).unwrap();
        assert_eq!(b_lp, 50);

        // A withdraws
        let a_back = calc_collateral_for_withdraw(150, 150, 100).unwrap();
        assert_eq!(a_back, 100);

        // B withdraws from remaining
        let b_back = calc_collateral_for_withdraw(50, 50, 50).unwrap();
        assert_eq!(b_back, 50);

        assert!(a_back + b_back <= 100 + 50);
    }

    // ── Dilution Protection ──

    #[test]
    fn test_no_dilution_attack() {
        // A deposits 1000 (1:1)
        let a_lp = calc_lp_for_deposit(0, 0, 1000).unwrap();

        // A's value before B
        let a_value_before = calc_collateral_for_withdraw(a_lp, 1000, a_lp).unwrap();
        assert_eq!(a_value_before, 1000);

        // B deposits 1 (tiny amount)
        let b_lp = calc_lp_for_deposit(1000, 1000, 1).unwrap();
        assert_eq!(b_lp, 1); // floor(1*1000/1000) = 1

        // A's value after B deposits
        let a_value_after = calc_collateral_for_withdraw(1001, 1001, 1000).unwrap();
        assert!(a_value_after >= a_value_before); // A not diluted
    }

    // ── Edge Cases ──

    #[test]
    fn test_zero_deposit_zero_lp() {
        assert_eq!(calc_lp_for_deposit(100, 200, 0), Some(0));
    }

    #[test]
    fn test_zero_burn_zero_col() {
        assert_eq!(calc_collateral_for_withdraw(100, 200, 0), Some(0));
    }

    #[test]
    fn test_deposit_into_zero_value_pool_blocked() {
        // Supply > 0 but value = 0 → blocked (C9 fix: protects existing holders'
        // claim on future insurance returns from dilution)
        assert_eq!(calc_lp_for_deposit(100, 0, 50), None);
    }

    #[test]
    fn test_deposit_orphaned_value_blocked() {
        // Supply = 0 but value > 0 → blocked (C9 fix: prevents theft of
        // orphaned insurance returns by first new depositor)
        assert_eq!(calc_lp_for_deposit(0, 500, 1), None);
    }

    #[test]
    fn test_large_values_no_overflow() {
        let max = u64::MAX / 2;
        // Should handle via u128 intermediates
        assert!(calc_lp_for_deposit(max, max, max).is_some());
        assert!(calc_collateral_for_withdraw(max, max, max).is_some());
    }

    #[test]
    fn test_u64_max_deposit() {
        // All three are u64::MAX → pro-rata path (supply > 0, value > 0)
        // u64::MAX as u128 * u64::MAX as u128 = (2^64-1)^2 = 2^128 - 2^65 + 1
        // u128::MAX = 2^128 - 1, so it fits. Result = u64::MAX.
        let result = calc_lp_for_deposit(u64::MAX, u64::MAX, u64::MAX);
        assert_eq!(result, Some(u64::MAX));
    }

    // ── Pool Value ──

    #[test]
    fn test_pool_value_normal() {
        assert_eq!(pool_value(1000, 300), Some(700));
    }

    #[test]
    fn test_pool_value_overdrawn() {
        assert_eq!(pool_value(100, 200), None);
    }

    #[test]
    fn test_pool_value_exact() {
        assert_eq!(pool_value(100, 100), Some(0));
    }

    // ── Rounding Direction ──

    #[test]
    fn test_lp_rounds_down_not_up() {
        // deposit=7, supply=3, pool_value=10 → 7*3/10 = 2.1 → should be 2
        let lp = calc_lp_for_deposit(3, 10, 7).unwrap();
        assert_eq!(lp, 2);
        // Verify: lp * pv <= dep * supply (pool-favoring)
        assert!((lp as u128) * 10 <= (7u128) * 3);
    }

    #[test]
    fn test_withdrawal_rounds_down_not_up() {
        // lp=3, supply=7, pool_value=10 → 3*10/7 = 4.28 → should be 4
        let col = calc_collateral_for_withdraw(7, 10, 3).unwrap();
        assert_eq!(col, 4);
        // Verify: col * supply <= lp * pv (pool-favoring)
        assert!((col as u128) * 7 <= (3u128) * 10);
    }

    // ── C9 Attack Scenarios ──

    #[test]
    fn test_c9_orphaned_insurance_theft_blocked() {
        // Scenario: All LP holders withdrew, then insurance returned to vault.
        // pool_value > 0, LP_supply = 0. Attacker deposits 1 token.
        // OLD behavior: attacker gets 1 LP (1:1), then withdraws entire pool_value.
        // NEW behavior: None — deposits blocked when orphaned value exists.
        assert_eq!(calc_lp_for_deposit(0, 10_000_000, 1), None);
    }

    #[test]
    fn test_c9_dilution_attack_blocked() {
        // Scenario: Pool fully flushed (value=0), LP holders still have tokens.
        // New depositor at 1:1 would dilute existing holders' insurance claims.
        // Blocked: pool_value == 0 with supply > 0.
        assert_eq!(calc_lp_for_deposit(1000, 0, 500), None);
    }

    #[test]
    fn test_c9_true_first_depositor_works() {
        // True first deposit: both supply and value are 0. 1:1 ratio.
        assert_eq!(calc_lp_for_deposit(0, 0, 1000), Some(1000));
    }

    #[test]
    fn test_c9_normal_pro_rata_unaffected() {
        // Normal state: supply > 0, value > 0. Pro-rata works as before.
        assert_eq!(calc_lp_for_deposit(1000, 2000, 500), Some(250));
    }

    // ── Monotonicity ──

    #[test]
    fn test_larger_deposit_more_lp() {
        let small = calc_lp_for_deposit(100, 200, 10).unwrap();
        let large = calc_lp_for_deposit(100, 200, 20).unwrap();
        assert!(large >= small);
    }

    #[test]
    fn test_larger_burn_more_collateral() {
        let small = calc_collateral_for_withdraw(100, 200, 10).unwrap();
        let large = calc_collateral_for_withdraw(100, 200, 20).unwrap();
        assert!(large >= small);
    }

    // ── PERC-272: Fee-inclusive Pool Value ──

    #[test]
    fn test_pool_value_with_fees() {
        assert_eq!(pool_value_with_fees(1000, 200, 100), Some(900));
    }

    #[test]
    fn test_pool_value_with_fees_zero() {
        assert_eq!(pool_value_with_fees(1000, 1000, 0), Some(0));
    }

    #[test]
    fn test_pool_value_with_fees_overflow() {
        assert_eq!(pool_value_with_fees(100, 200, 50), None);
    }

    // ── PERC-303: Tranche Tests ──

    #[test]
    fn test_junior_first_deposit_1_to_1() {
        assert_eq!(calc_junior_lp_for_deposit(0, 0, 1000), Some(1000));
    }

    #[test]
    fn test_junior_pro_rata() {
        assert_eq!(calc_junior_lp_for_deposit(1000, 2000, 500), Some(250));
    }

    #[test]
    fn test_senior_first_deposit_1_to_1() {
        // True first senior depositor (empty senior sub-pool) → 1:1.
        assert_eq!(calc_senior_lp_for_deposit(0, 0, 1000), Some(1000));
    }

    #[test]
    fn test_senior_pro_rata() {
        // Senior sub-pool worth 2x → half the LP per token (rounds down, pool-favoring).
        assert_eq!(calc_senior_lp_for_deposit(1000, 2000, 500), Some(250));
    }

    #[test]
    fn test_senior_deposit_orphaned_value_blocked() {
        // Senior LP supply 0 but senior balance > 0 (orphaned value): the math
        // helper blocks (the caller `process_deposit` handles the legitimate
        // first-senior bootstrap via its `senior_total_lp() == 0` branch).
        assert_eq!(calc_senior_lp_for_deposit(0, 500, 1000), None);
    }

    #[test]
    fn test_senior_deposit_round_trip_no_profit_after_loss() {
        // Deposit then immediate withdraw on the senior sub-pool must not profit.
        // Senior sub-pool after a junior-absorbed loss: senior_total_lp=1000, senior_balance=1000.
        let lp = calc_senior_lp_for_deposit(1000, 1000, 1000).unwrap(); // 1000 LP
                                                                        // After deposit, senior_total_lp=2000, senior_balance=2000.
        let back = calc_senior_collateral_for_withdraw(2000, 2000, lp).unwrap();
        assert!(
            back <= 1000,
            "senior round-trip must not profit (got {back})"
        );
    }

    #[test]
    fn test_junior_withdraw_proportional() {
        // N7: 500*(2000+1)/(1000+1) = 999.500... -> floor 999 (was exact 1000 pre-offset).
        assert_eq!(
            calc_junior_collateral_for_withdraw(1000, 2000, 500),
            Some(999)
        );
    }

    #[test]
    fn test_last_junior_full_burn_pays_whole_balance() {
        // The Kani port_161 counterexample: ejb 1000, jlp 1. N7 formula pays 500.
        assert_eq!(calc_collateral_for_withdraw(1, 1000, 1), Some(500));
        assert_eq!(calc_junior_collateral_for_withdraw(1, 1000, 1), Some(1000));
        // Partial burns are unchanged.
        assert_eq!(
            calc_junior_collateral_for_withdraw(2, 1000, 1),
            calc_collateral_for_withdraw(2, 1000, 1)
        );
        // Over-burn and zero supply refuse.
        assert_eq!(calc_junior_collateral_for_withdraw(1, 1000, 2), None);
        assert_eq!(calc_junior_collateral_for_withdraw(0, 0, 0), None);
    }

    /// Exhaustive on a small grid: the full-burn payout is exactly the balance, the
    /// extra over the N7 formula is under one junior share price `ceil((bal+1)/(supply+1))`,
    /// and every partial burn is still bounded by the formula (never above the balance).
    #[test]
    fn test_last_junior_extra_bounded_by_one_share_price() {
        for supply in 1u64..=64 {
            for bal in 0u64..=2_048 {
                let full = calc_junior_collateral_for_withdraw(supply, bal, supply).unwrap();
                assert_eq!(full, bal);
                let n7 = calc_collateral_for_withdraw(supply, bal, supply).unwrap();
                assert!(n7 <= bal);
                let price = (bal + 1).div_ceil(supply + 1);
                assert!(full - n7 <= price, "extra {} > price {price}", full - n7);
                for lp in 1..supply {
                    let part = calc_junior_collateral_for_withdraw(supply, bal, lp).unwrap();
                    assert_eq!(part, calc_collateral_for_withdraw(supply, bal, lp).unwrap());
                    assert!(part <= bal);
                }
            }
        }
    }

    /// Native replay of stake `tests/kani_v5.rs::port_161_recovery_never_windfalls_protected_senior`
    /// (kani/v22-final a126448) on the fixed payout, over a dense grid. Pre-fix this fails
    /// at `sp=0, jb0=1000, nl=0, jlp=1` (senior 500 > 0; the reviewed instance is
    /// `sp=1000` -> senior 1500).
    #[test]
    fn test_port_161_native_replay_with_fixed_payout() {
        use crate::state::StakePool;
        use bytemuck::Zeroable;
        let vals = [0u64, 1, 2, 3, 7, 100, 999, 1_000, 1_001, 4_095];
        let mut checked = 0u64;
        for &sp in &vals {
            for &jb0 in &vals {
                for &nl in &vals {
                    for &jlp in &[1u64, 2, 3, 10, 1_000, 5_000] {
                        let deposited = sp + jb0;
                        if nl > deposited {
                            continue;
                        }
                        let mut p = StakePool::zeroed();
                        p.total_deposited = deposited;
                        p.total_flushed = nl;
                        p.set_tranche_enabled(true);
                        p.set_junior_balance(jb0);
                        p.set_junior_total_lp(jlp);
                        let ejb = p.effective_junior_balance();
                        let l = jb0 - ejb;
                        let payout = calc_junior_collateral_for_withdraw(jlp, ejb, jlp).unwrap();
                        p.total_withdrawn = payout;
                        p.total_returned = l;
                        p.set_realized_junior_loss(l);
                        p.set_junior_balance(0);
                        p.set_junior_total_lp(0);
                        let max_r = p.total_flushed.saturating_sub(p.total_returned);
                        for r in [0, max_r / 2, max_r] {
                            let mut q = p;
                            q.total_returned += r;
                            if let Some(senior) = q.senior_balance() {
                                assert!(
                                    senior <= sp,
                                    "windfall: sp={sp} jb0={jb0} nl={nl} jlp={jlp} r={r} s={senior}"
                                );
                                checked += 1;
                            }
                        }
                    }
                }
            }
        }
        assert!(
            checked > 1_000,
            "replay must actually check states ({checked})"
        );
        // The reviewed counterexample itself: jb0=1000, nl=0, jlp=1, sp=1000.
        let mut p = StakePool::zeroed();
        p.total_deposited = 2_000;
        p.set_tranche_enabled(true);
        p.set_junior_balance(1_000);
        p.set_junior_total_lp(1);
        let payout =
            calc_junior_collateral_for_withdraw(1, p.effective_junior_balance(), 1).unwrap();
        p.total_withdrawn = payout;
        p.set_junior_balance(0);
        p.set_junior_total_lp(0);
        assert_eq!(
            p.senior_balance(),
            Some(1_000),
            "senior == sp, no 1500 windfall"
        );
    }

    #[test]
    fn test_junior_withdraw_after_loss() {
        assert_eq!(
            calc_junior_collateral_for_withdraw(1000, 500, 1000),
            Some(500)
        );
    }

    #[test]
    fn test_senior_withdraw_full_protection() {
        // N7: 500*(1000+1)/(500+1) = 999.001... -> floor 999 (was exact 1000 pre-offset).
        assert_eq!(
            calc_senior_collateral_for_withdraw(500, 1000, 500),
            Some(999)
        );
    }

    #[test]
    fn test_distribute_loss_junior_absorbs_all() {
        let (j, s) = distribute_loss(1000, 5000, 800);
        assert_eq!(j, 800);
        assert_eq!(s, 0);
    }

    #[test]
    fn test_distribute_loss_junior_wiped() {
        let (j, s) = distribute_loss(1000, 5000, 1500);
        assert_eq!(j, 1000);
        assert_eq!(s, 500);
    }

    #[test]
    fn test_distribute_loss_total_wipe() {
        let (j, s) = distribute_loss(1000, 5000, 10000);
        assert_eq!(j, 1000);
        assert_eq!(s, 5000);
    }

    #[test]
    fn test_distribute_loss_zero() {
        let (j, s) = distribute_loss(1000, 5000, 0);
        assert_eq!(j, 0);
        assert_eq!(s, 0);
    }

    #[test]
    fn test_distribute_fees_2x_multiplier() {
        let (jf, sf) = distribute_fees(1000, 4000, 20000, 600);
        assert_eq!(jf, 200);
        assert_eq!(sf, 400);
    }

    #[test]
    fn test_distribute_fees_no_junior() {
        let (jf, sf) = distribute_fees(0, 5000, 20000, 1000);
        assert_eq!(jf, 0);
        assert_eq!(sf, 1000);
    }

    #[test]
    fn test_distribute_fees_no_senior() {
        let (jf, sf) = distribute_fees(5000, 0, 20000, 1000);
        assert_eq!(jf, 1000);
        assert_eq!(sf, 0);
    }

    #[test]
    fn test_distribute_fees_zero_fee() {
        let (jf, sf) = distribute_fees(1000, 4000, 20000, 0);
        assert_eq!(jf, 0);
        assert_eq!(sf, 0);
    }

    // #120: at extreme balances/fee the inner `r * junior_weight` overflows u128.
    // The old fallback handed junior 100%; these assert the exact proportional split.
    // Expected values computed with arbitrary-precision integers (junior = floor(
    // total_fee * junior_weight / total_weight), senior = total_fee - junior).
    #[test]
    fn test_distribute_fees_overflow_proportional() {
        let max = u64::MAX;
        // Symmetric, 5x junior mult → junior weight 50000, senior 10000 → 5/6 vs 1/6.
        let (jf, sf) = distribute_fees(max, max, 50000, max);
        assert_eq!(jf, 15372286728091293012);
        assert_eq!(sf, 3074457345618258603);
        assert_eq!((jf as u128) + (sf as u128), max as u128); // conservation
        assert!(sf > 0, "#120: protected senior must not be zeroed out");

        // Junior-heavy.
        let (jf, sf) = distribute_fees(max, 1_000_000, 50000, max);
        assert_eq!(jf, 18446744073709351615);
        assert_eq!(sf, 200000);

        // Senior-heavy.
        let (jf, sf) = distribute_fees(1_000_000, max, 50000, max);
        assert_eq!(jf, 4999999);
        assert_eq!(sf, 18446744073704551616);

        // Mid-range values that still overflow the naive product.
        let (jf, sf) = distribute_fees(max / 2, max / 3, 30000, max / 7);
        assert_eq!(jf, 2156112943680337201);
        assert_eq!(sf, 479136209706741601);
    }

    #[test]
    fn test_mul_div_floor_matches_native_when_product_fits() {
        // Fast-path agreement with the native computation across a range of values.
        for &(a, b, d) in &[
            (1_000_000u128, 500_000u128, 1_500_000u128),
            (0, 123, 7),
            (u64::MAX as u128, 3, 7),
            (12345678, 87654321, 999983),
            (1, 1, 1),
        ] {
            assert_eq!(mul_div_floor(a, b, d), (a * b) / d);
        }
        // Slow-path (a*b overflows u128) sanity: floor(2^120 * 2^120 / 2^120) == 2^120.
        let big = 1u128 << 120;
        assert_eq!(mul_div_floor(big, big, big), big);
    }

    #[test]
    fn test_senior_protected_when_junior_covers() {
        assert!(senior_protected(1000, 5000, 800));
    }

    #[test]
    fn test_senior_not_protected_when_loss_exceeds_junior() {
        assert!(!senior_protected(1000, 5000, 1500));
    }

    // ── PERC-313: HWM Floor ──

    #[test]
    fn test_hwm_floor_basic() {
        assert_eq!(hwm_floor(1000, 5000), Some(500));
    }

    #[test]
    fn test_hwm_floor_zero_tvl() {
        assert_eq!(hwm_floor(0, 5000), Some(0));
    }

    #[test]
    fn test_hwm_floor_zero_bps() {
        assert_eq!(hwm_floor(1000, 0), Some(0));
    }

    #[test]
    fn test_hwm_floor_100_percent() {
        assert_eq!(hwm_floor(1000, 10_000), Some(1000));
    }

    #[test]
    fn test_hwm_floor_rounds_down() {
        assert_eq!(hwm_floor(999, 5000), Some(499));
    }

    #[test]
    fn test_hwm_floor_large_values() {
        let result = hwm_floor(u64::MAX, 5000);
        assert!(result.is_some());
        assert_eq!(result.unwrap(), u64::MAX / 2);
    }

    #[test]
    fn test_hwm_withdrawal_allowed_above_floor() {
        assert!(hwm_withdrawal_allowed(600, 1000, 5000));
    }

    #[test]
    fn test_hwm_withdrawal_allowed_at_floor() {
        assert!(hwm_withdrawal_allowed(500, 1000, 5000));
    }

    #[test]
    fn test_hwm_withdrawal_blocked_below_floor() {
        assert!(!hwm_withdrawal_allowed(499, 1000, 5000));
    }

    #[test]
    fn test_hwm_withdrawal_allowed_zero_floor() {
        assert!(hwm_withdrawal_allowed(0, 1000, 0));
    }

    #[test]
    fn test_hwm_withdrawal_blocked_100_percent_floor() {
        assert!(!hwm_withdrawal_allowed(999, 1000, 10_000));
        assert!(hwm_withdrawal_allowed(1000, 1000, 10_000));
    }

    #[test]
    fn test_fee_appreciation_increases_share_price() {
        let lp_before = calc_collateral_for_withdraw(1000, 1000, 100).unwrap();
        assert_eq!(lp_before, 100); // supply == value -> offset cancels exactly
                                    // N7: 100*(1200+1)/(1000+1) = 119.98... -> floor 119 (was exact 120 pre-offset).
        let lp_after = calc_collateral_for_withdraw(1000, 1200, 100).unwrap();
        assert_eq!(lp_after, 119);
        assert!(
            lp_after > lp_before,
            "fee appreciation must still raise share price"
        );
    }

    // ── N7 (CONSOLIDATED-PLAN §2.2): virtual-offset mutation checks ─────────
    //
    // These assert the offset formula produces a DIFFERENT (strictly more
    // conservative) result than the pre-N7 exact formula whenever supply != value
    // — i.e. that VIRTUAL_SHARES/VIRTUAL_ASSETS are actually wired into the
    // arithmetic, not silently zeroed out or dead code. If a future edit
    // regresses the offset back to 0 (equivalent to removing it), these fail.

    /// Reimplementation of the PRE-N7 exact (no-offset) formula, used only as a
    /// mutation-check baseline in this test module — never call this in production.
    fn pre_n7_calc_lp_for_deposit_baseline(
        total_lp_supply: u64,
        total_pool_value: u64,
        deposit_amount: u64,
    ) -> Option<u64> {
        if total_lp_supply == 0 && total_pool_value == 0 {
            Some(deposit_amount)
        } else if total_lp_supply == 0 || total_pool_value == 0 {
            None
        } else {
            let lp = (deposit_amount as u128)
                .checked_mul(total_lp_supply as u128)?
                .checked_div(total_pool_value as u128)?;
            (lp <= u64::MAX as u128).then_some(lp as u64)
        }
    }

    fn pre_n7_calc_collateral_for_withdraw_baseline(
        total_lp_supply: u64,
        total_pool_value: u64,
        lp_amount: u64,
    ) -> Option<u64> {
        if total_lp_supply == 0 {
            return None;
        }
        let col = (lp_amount as u128)
            .checked_mul(total_pool_value as u128)?
            .checked_div(total_lp_supply as u128)?;
        (col <= u64::MAX as u128).then_some(col as u64)
    }

    #[test]
    fn n7_mutation_check_deposit_offset_diverges_from_pre_n7_baseline() {
        // supply != value -> the offset must change the result (pool-favoring,
        // i.e. <= the pre-N7 baseline). If this ever becomes an EQUALITY, the
        // offset has been silently removed/zeroed — that's the regression this
        // test exists to catch.
        let (supply, value, deposit) = (900_000u64, 400_000u64, 400_000u64);
        let pre_n7 = pre_n7_calc_lp_for_deposit_baseline(supply, value, deposit).unwrap();
        let current = calc_lp_for_deposit(supply, value, deposit).unwrap();
        assert!(
            current < pre_n7,
            "N7 REGRESSION: calc_lp_for_deposit({supply},{value},{deposit}) = {current} must be \
             STRICTLY LESS than the pre-N7 baseline {pre_n7} — equality means the virtual \
             offset was removed"
        );
        assert!(
            current > 0,
            "sanity: this deposit must still mint something"
        );
    }

    #[test]
    fn n7_mutation_check_withdraw_offset_diverges_from_pre_n7_baseline() {
        let (supply, value, lp) = (1_000u64, 2_000u64, 500u64);
        let pre_n7 = pre_n7_calc_collateral_for_withdraw_baseline(supply, value, lp).unwrap();
        let current = calc_collateral_for_withdraw(supply, value, lp).unwrap();
        assert!(
            current < pre_n7,
            "N7 REGRESSION: calc_collateral_for_withdraw({supply},{value},{lp}) = {current} must \
             be STRICTLY LESS than the pre-N7 baseline {pre_n7} — equality means the virtual \
             offset was removed"
        );
    }

    #[test]
    fn n7_mutation_check_zero_offset_would_reproduce_exact_pre_n7_values_on_full_test_suite() {
        // Direct proof that VIRTUAL_SHARES/VIRTUAL_ASSETS are the ONLY delta between
        // the two formulas: with supply == value (offset cancels identically for any
        // nonzero offset magnitude), current and pre-N7 baseline must match exactly —
        // proving the divergence seen in the tests above comes from the offset, not
        // from an unrelated formula change.
        let current = calc_lp_for_deposit(500_000, 500_000, 250_000).unwrap();
        let pre_n7 = pre_n7_calc_lp_for_deposit_baseline(500_000, 500_000, 250_000).unwrap();
        assert_eq!(
            current, pre_n7,
            "supply==value must cancel the offset exactly"
        );
    }

    // ── D8 / #318: mark-to-close pricing and the maturity gate ─────────────────────────────

    #[test]
    fn d8_pending_growth_is_the_stakers_part_of_the_closeout_split() {
        // FEE_ONLY: 5M fund, seed 3M, nothing forwarded: 2M growth.
        assert_eq!(pending_closeout_growth(0, 5_000_000, 3_000_000, 0, None), 2_000_000);
        // an unbooked donation is split the same way as the payout
        assert_eq!(pending_closeout_growth(1_000, 5_000_000, 3_000_000, 0, None), 2_001_000);
        // fund == seed: the whole fund is the creator's
        assert_eq!(pending_closeout_growth(0, 5_000_000, 5_000_000, 0, None), 0);
        // part of the seed already forwarded: the rest of the fund is growth
        assert_eq!(pending_closeout_growth(0, 5_000_000, 5_000_000, 3_000_000, None), 3_000_000);
        // FIRST_LOSS: creator class worth 5M, seed 3M, released-so-far 0 + 5M
        assert_eq!(pending_closeout_growth(0, 5_000_000, 3_000_000, 0, Some(5_000_000)), 2_000_000);
        // creator class lost value: the seed return is capped by it, no growth
        assert_eq!(pending_closeout_growth(0, 2_000_000, 3_000_000, 0, Some(2_000_000)), 0);
        // nothing pending
        assert_eq!(pending_closeout_growth(0, 0, 3_000_000, 0, None), 0);
    }

    /// Exhaustive small grid of the no-dilution inequality (a Kani harness over the u128 division
    /// did not terminate at u8 width): a deposit priced at
    /// `P = pv + G`, followed by the close-out booking `G`, leaves the incumbent LP worth at least
    /// `P - D / (S + lp)`, and marking never mints more LP than the unmarked price.
    #[test]
    fn d8_marked_deposit_does_not_dilute_incumbents_exhaustive_grid() {
        for s in 1u64..48 {
            for pv in 1u64..48 {
                for g in 0u64..48 {
                    for d in 0u64..64 {
                        let p = pv + g;
                        let lp = calc_lp_for_deposit(s, p, d).unwrap();
                        let lp0 = calc_lp_for_deposit(s, pv, d).unwrap();
                        assert!(lp <= lp0);
                        let lhs = s as u128 * (p as u128 + d as u128) + d as u128;
                        let rhs = p as u128 * (s as u128 + lp as u128);
                        assert!(lhs >= rhs, "s={s} pv={pv} g={g} d={d} lp={lp}");
                    }
                }
            }
        }
    }

    /// The JIT numbers of the memo: 100M against a 10M incumbent and 2M of growth: unmarked the
    /// late deposit takes D/(D+S) of it; marked it takes (to rounding) nothing.
    #[test]
    fn d8_jit_capture_before_and_after_marking() {
        let (s, pv, g, d) = (10_000_000u64, 10_000_000u64, 2_000_000u64, 100_000_000u64);
        let value_after_close = |priced_at: u64| -> u64 {
            let lp = calc_lp_for_deposit(s, priced_at, d).unwrap();
            (lp as u128 * (pv + g + d) as u128 / (s + lp) as u128) as u64
        };
        let unmarked = value_after_close(pv);
        let marked = value_after_close(pv + g);
        assert!(unmarked > d + 1_800_000, "unmarked JIT capture {}", unmarked - d);
        assert!(marked <= d + 1, "marked JIT capture {}", marked.saturating_sub(d));
    }

    #[test]
    fn d8_maturity_haircut_examples() {
        let gate = 150;
        // record: 1000 LP, 300 young (cost 300), young at slot 1000; terminal at 1100 (young).
        // burn 1000 (all): value 1500 -> young part value 450, cost 300 -> haircut 150.
        assert_eq!(maturity_haircut((300, 300, 1000), 1000, 1000, 1500, Some(1100), gate), (150, 300, 300));
        // terminal at 1150: exactly `gate` later = mature, no haircut (bookkeeping still moves).
        assert_eq!(maturity_haircut((300, 300, 1000), 1000, 1000, 1500, Some(1150), gate), (0, 300, 300));
        // terminal at 1149: young.
        assert_eq!(maturity_haircut((300, 300, 1000), 1000, 1000, 1500, Some(1149), gate).0, 150);
        // no terminal (Live): never a haircut.
        assert_eq!(maturity_haircut((300, 300, 1000), 1000, 1000, 1500, None, gate).0, 0);
        // burn only the mature 700: young untouched.
        assert_eq!(maturity_haircut((300, 300, 1000), 1000, 700, 1000, Some(1100), gate), (0, 0, 0));
        // burn 800: 100 young burned (mature first), cost 100, value 1000*100/800 = 125 -> 25.
        assert_eq!(maturity_haircut((300, 300, 1000), 1000, 800, 1000, Some(1100), gate), (25, 100, 100));
        // a loss: the young part is worth less than its cost: paid in full.
        assert_eq!(maturity_haircut((300, 300, 1000), 1000, 1000, 500, Some(1100), gate).0, 0);
        // no young record.
        assert_eq!(maturity_haircut((0, 0, 0), 1000, 1000, 1500, Some(1100), gate), (0, 0, 0));
        // record young_lp larger than lp_amount is clamped.
        let (h, yb, _) = maturity_haircut((5000, 5000, 1000), 100, 100, 150, Some(1100), gate);
        assert!(h <= 150 && yb <= 100);
    }

    /// Exhaustive small grid of the `maturity_haircut` bounds.
    #[test]
    fn d8_maturity_haircut_bounds_exhaustive_grid() {
        let gate = 3u64;
        for young_lp in 0u64..7 {
            for young_cost in [0u64, 1, 5, 9] {
                for young_slot in 0u64..4 {
                    for lp_amount in 0u64..8 {
                        for lp_burn in 0..=lp_amount {
                            for payout in [0u64, 1, 4, 11, 40] {
                                for terminal in [None, Some(0u64), Some(2), Some(3), Some(5), Some(9)] {
                                    let (h, yb, cb) = maturity_haircut(
                                        (young_lp, young_cost, young_slot), lp_amount, lp_burn,
                                        payout, terminal, gate,
                                    );
                                    assert!(h <= payout);
                                    assert!(yb <= young_lp.min(lp_burn) && yb <= lp_amount);
                                    assert!(cb <= young_cost);
                                    let young = young_lp.min(lp_amount);
                                    let mature = lp_amount - young;
                                    if lp_burn <= mature || young == 0 {
                                        assert_eq!((h, yb, cb), (0, 0, 0));
                                    }
                                    let in_gate = matches!(terminal, Some(t) if young_slot + gate > t);
                                    if !in_gate {
                                        assert_eq!(h, 0);
                                    }
                                    if yb > 0 && lp_burn > 0 && in_gate {
                                        let vp = payout * yb / lp_burn;
                                        assert_eq!(payout - h, (payout - vp) + vp.min(cb));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

// ═══════════════════════════════════════════════════════════════
// Kani Formal Verification
// ═══════════════════════════════════════════════════════════════
//
// Production-type (u64/u128) proofs live in kani-proofs/ crate with
// u32/u64 mirrors for CBMC tractability. See kani-proofs/src/lib.rs.
//
// Keeping this note here so nobody adds u64 Kani proofs that timeout.

// (PERC-272 tests moved to mod tests above)

#[cfg(test)]
mod pro_rata_replay {
    use super::*;

    // Replay seed for the sweep below; changing it only changes which pools are sampled.
    const REPLAY_SEED: u64 = 0xA6E1_52D8_0F47_93BC;

    fn lane(s: &mut u64) -> u64 {
        // splitmix64 step
        *s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *s;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// With the virtual offset in place a mint followed by a full redeem of the
    /// minted LP can only round toward the pool, never against it.
    #[test]
    fn stake_ember_ledger_0xa6e1_mint_then_redeem_stays_inside_the_deposit() {
        let mut s = REPLAY_SEED;
        let mut live = 0u32;
        for _ in 0..128 {
            let supply = lane(&mut s) % 4_000_000_019;
            let value = lane(&mut s) % 4_000_000_019;
            let dep = lane(&mut s) % 1_000_003 + 1;
            if supply == 0 {
                continue;
            }
            if let Some(lp) = calc_lp_for_deposit(supply, value, dep) {
                let back = calc_collateral_for_withdraw(supply + lp, value + dep, lp)
                    .expect("supply is non-zero here");
                assert!(back <= dep, "redeemed {back} against a deposit of {dep}");
                live += 1;
            }
        }
        assert!(live > 0);
    }

    /// The tail lane settles before the head re-reads: junior takes the loss
    /// first, so the cases below climb from inside junior to past both tranches.
    #[test]
    fn loss_waterfall_climbs_through_both_tranches() {
        let cases: [(u64, u64, u64, (u64, u64)); 5] = [
            (4_100, 9_700, 1, (1, 0)),
            (4_100, 9_700, 4_100, (4_100, 0)),
            (4_100, 9_700, 4_101, (4_100, 1)),
            (4_100, 9_700, 13_800, (4_100, 9_700)),
            (4_100, 9_700, u64::MAX, (4_100, 9_700)),
        ];
        for (jr, sr, loss, want) in cases {
            let got = distribute_loss(jr, sr, loss);
            assert_eq!(got, want, "jr={jr} sr={sr} loss={loss}");
        }
    }
}
