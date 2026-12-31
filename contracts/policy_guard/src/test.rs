#![cfg(test)]

use super::*;
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    token, vec, Address, BytesN, Env,
};

const DEFAULT_BURST_WINDOW_SECS: u64 = 60;
const DEFAULT_MAX_BURST_TXS: u32 = 10;

struct VaultFixture<'a> {
    contract_id: Address,
    client: StellarGatePolicyGuardClient<'a>,
    token_id: Address,
    token_client: token::Client<'a>,
    token_admin: token::StellarAssetClient<'a>,
    owner: Address,
    agent: Address,
    merchant: Address,
    attacker: Address,
}

fn setup_env(start_ledger: u32, start_ts: u64) -> Env {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|li| {
        li.sequence_number = start_ledger;
        li.timestamp = start_ts;
    });
    env
}

fn setup_fixture<'a>(env: &'a Env, owner_mint: i128) -> VaultFixture<'a> {
    let contract_id = env.register(StellarGatePolicyGuard, ());
    let client = StellarGatePolicyGuardClient::new(env, &contract_id);

    let sac_admin = Address::generate(env);
    let sac = env.register_stellar_asset_contract_v2(sac_admin);
    let token_id = sac.address();
    let token_client = token::Client::new(env, &token_id);
    let token_admin = token::StellarAssetClient::new(env, &token_id);

    let owner = Address::generate(env);
    let agent = Address::generate(env);
    let merchant = Address::generate(env);
    let attacker = Address::generate(env);

    if owner_mint > 0 {
        token_admin.mint(&owner, &owner_mint);
    }

    // Critical custody invariant: delegated AI agent starts with ZERO treasury tokens!
    assert_eq!(token_client.balance(&agent), 0);

    VaultFixture {
        contract_id,
        client,
        token_id,
        token_client,
        token_admin,
        owner,
        agent,
        merchant,
        attacker,
    }
}

fn sample_challenge(env: &Env, tag: u8) -> BytesN<32> {
    BytesN::from_array(env, &[tag; 32])
}

#[test]
fn test_01_happy_path_real_sac_deposit_and_atomic_vault_settlement() {
    let env = setup_env(1_000, 1_700_000_000);
    let fx = setup_fixture(&env, 500_000_000); // 50 XLM minted to owner

    let state = fx.client.init_policy(
        &fx.owner,
        &fx.agent,
        &fx.token_id,
        &50_000_000,  // 5 XLM per-tx cap
        &150_000_000, // 15 XLM window cap
        &100,
        &5_000,
        &vec![&env, fx.merchant.clone()],
        &DEFAULT_BURST_WINDOW_SECS,
        &DEFAULT_MAX_BURST_TXS,
    );
    assert_eq!(state.token, fx.token_id);
    assert_eq!(state.vault_balance_stroops, 0);
    assert_eq!(state.expected_nonce, 0);
    assert!(!state.paused);
    assert!(!state.revoked);

    // Owner deposits 25 XLM real SAC into vault
    let bal_after_dep = fx.client.deposit(&fx.owner, &fx.agent, &250_000_000);
    assert_eq!(bal_after_dep, 250_000_000);
    assert_eq!(fx.client.get_vault_balance(&fx.agent), 250_000_000);
    assert_eq!(fx.token_client.balance(&fx.owner), 250_000_000);
    assert_eq!(fx.token_client.balance(&fx.contract_id), 250_000_000);
    assert_eq!(fx.token_client.balance(&fx.agent), 0);

    // Agent (with 0 personal tokens!) settles 2.5 XLM directly from contract vault -> merchant
    let challenge = sample_challenge(&env, 0xAB);
    let receipt = fx
        .client
        .authorize_payment(&fx.agent, &fx.merchant, &25_000_000, &0, &challenge);

    assert_eq!(receipt.token, fx.token_id);
    assert_eq!(receipt.amount_stroops, 25_000_000);
    assert_eq!(receipt.nonce, 0);
    assert_eq!(receipt.ledger, 1_000);
    assert_eq!(receipt.remaining_window_stroops, 125_000_000);
    assert_eq!(receipt.vault_balance_after_stroops, 225_000_000);

    let expected_hash = fx
        .client
        .compute_receipt_hash(&0, &25_000_000, &1_000, &challenge);
    assert_eq!(receipt.receipt_hash, expected_hash);

    // Exact SAC supply conservation: owner + contract + merchant == minted (50 XLM), agent == 0
    assert_eq!(fx.token_client.balance(&fx.owner), 250_000_000);
    assert_eq!(fx.token_client.balance(&fx.contract_id), 225_000_000);
    assert_eq!(fx.token_client.balance(&fx.merchant), 25_000_000);
    assert_eq!(fx.token_client.balance(&fx.agent), 0);

    // On-chain settled receipt lookup returns exact receipt
    let stored_receipt = fx.client.get_settlement_receipt(&fx.agent, &challenge);
    assert_eq!(stored_receipt, receipt);

    let updated = fx.client.get_policy(&fx.agent);
    assert_eq!(updated.expected_nonce, 1);
    assert_eq!(updated.tx_count, 1);
    assert_eq!(updated.vault_balance_stroops, 225_000_000);
    assert_eq!(updated.window_spent_stroops, 25_000_000);
    assert_eq!(updated.total_spent_stroops, 25_000_000);
}

#[test]
fn test_02_reject_exceeds_per_tx_cap() {
    let env = setup_env(1_000, 1_700_000_000);
    let fx = setup_fixture(&env, 200_000_000);
    fx.client.init_policy(
        &fx.owner,
        &fx.agent,
        &fx.token_id,
        &10_000_000,
        &50_000_000,
        &100,
        &5_000,
        &vec![&env, fx.merchant.clone()],
        &DEFAULT_BURST_WINDOW_SECS,
        &DEFAULT_MAX_BURST_TXS,
    );
    fx.client.deposit(&fx.owner, &fx.agent, &100_000_000);

    let res = fx.client.try_authorize_payment(
        &fx.agent,
        &fx.merchant,
        &10_000_001,
        &0,
        &sample_challenge(&env, 0x01),
    );
    assert_eq!(res, Err(Ok(PolicyError::ExceedsPerTxCap)));

    // State & SAC balances must remain completely unchanged
    let state = fx.client.get_policy(&fx.agent);
    assert_eq!(state.expected_nonce, 0);
    assert_eq!(state.window_spent_stroops, 0);
    assert_eq!(state.vault_balance_stroops, 100_000_000);
    assert_eq!(fx.token_client.balance(&fx.merchant), 0);
}

#[test]
fn test_03_reject_exceeds_window_cap() {
    let env = setup_env(2_000, 1_700_000_000);
    let fx = setup_fixture(&env, 200_000_000);
    fx.client.init_policy(
        &fx.owner,
        &fx.agent,
        &fx.token_id,
        &50_000_000,
        &80_000_000,
        &100,
        &5_000,
        &vec![&env, fx.merchant.clone()],
        &DEFAULT_BURST_WINDOW_SECS,
        &DEFAULT_MAX_BURST_TXS,
    );
    fx.client.deposit(&fx.owner, &fx.agent, &150_000_000);

    let r1 = fx.client.authorize_payment(
        &fx.agent,
        &fx.merchant,
        &50_000_000,
        &0,
        &sample_challenge(&env, 0x11),
    );
    assert_eq!(r1.remaining_window_stroops, 30_000_000);

    let r2 = fx.client.try_authorize_payment(
        &fx.agent,
        &fx.merchant,
        &40_000_000,
        &1,
        &sample_challenge(&env, 0x12),
    );
    assert_eq!(r2, Err(Ok(PolicyError::ExceedsWindowCap)));

    let r3 = fx.client.authorize_payment(
        &fx.agent,
        &fx.merchant,
        &30_000_000,
        &1,
        &sample_challenge(&env, 0x13),
    );
    assert_eq!(r3.remaining_window_stroops, 0);
    assert_eq!(fx.token_client.balance(&fx.merchant), 80_000_000);
    assert_eq!(fx.token_client.balance(&fx.contract_id), 70_000_000);
}

#[test]
fn test_04_reject_unauthorized_recipient_prompt_injection() {
    let env = setup_env(1_000, 1_700_000_000);
    let fx = setup_fixture(&env, 200_000_000);
    fx.client.init_policy(
        &fx.owner,
        &fx.agent,
        &fx.token_id,
        &20_000_000,
        &100_000_000,
        &100,
        &5_000,
        &vec![&env, fx.merchant.clone()],
        &DEFAULT_BURST_WINDOW_SECS,
        &DEFAULT_MAX_BURST_TXS,
    );
    fx.client.deposit(&fx.owner, &fx.agent, &100_000_000);

    let res = fx.client.try_authorize_payment(
        &fx.agent,
        &fx.attacker,
        &1_000_000,
        &0,
        &sample_challenge(&env, 0xDE),
    );
    assert_eq!(res, Err(Ok(PolicyError::RecipientNotAllowed)));
    assert_eq!(fx.token_client.balance(&fx.attacker), 0);
    assert_eq!(fx.token_client.balance(&fx.contract_id), 100_000_000);
}

#[test]
fn test_05_reject_expired_session() {
    let env = setup_env(1_000, 1_700_000_000);
    let fx = setup_fixture(&env, 100_000_000);
    fx.client.init_policy(
        &fx.owner,
        &fx.agent,
        &fx.token_id,
        &10_000_000,
        &30_000_000,
        &50,
        &1_200,
        &vec![&env, fx.merchant.clone()],
        &DEFAULT_BURST_WINDOW_SECS,
        &DEFAULT_MAX_BURST_TXS,
    );
    fx.client.deposit(&fx.owner, &fx.agent, &50_000_000);

    env.ledger().with_mut(|li| li.sequence_number = 1_200);
    let ok = fx.client.authorize_payment(
        &fx.agent,
        &fx.merchant,
        &5_000_000,
        &0,
        &sample_challenge(&env, 0x20),
    );
    assert_eq!(ok.ledger, 1_200);

    env.ledger().with_mut(|li| li.sequence_number = 1_201);
    let err = fx.client.try_authorize_payment(
        &fx.agent,
        &fx.merchant,
        &1_000_000,
        &1,
        &sample_challenge(&env, 0x21),
    );
    assert_eq!(err, Err(Ok(PolicyError::SessionExpired)));
}

#[test]
fn test_06_reject_replay_and_out_of_order_nonce() {
    let env = setup_env(1_000, 1_700_000_000);
    let fx = setup_fixture(&env, 100_000_000);
    fx.client.init_policy(
        &fx.owner,
        &fx.agent,
        &fx.token_id,
        &10_000_000,
        &50_000_000,
        &100,
        &5_000,
        &vec![&env, fx.merchant.clone()],
        &DEFAULT_BURST_WINDOW_SECS,
        &DEFAULT_MAX_BURST_TXS,
    );
    fx.client.deposit(&fx.owner, &fx.agent, &50_000_000);

    let skip = fx.client.try_authorize_payment(
        &fx.agent,
        &fx.merchant,
        &2_000_000,
        &1,
        &sample_challenge(&env, 0x30),
    );
    assert_eq!(skip, Err(Ok(PolicyError::InvalidNonce)));

    fx.client.authorize_payment(
        &fx.agent,
        &fx.merchant,
        &2_000_000,
        &0,
        &sample_challenge(&env, 0x31),
    );

    let replay = fx.client.try_authorize_payment(
        &fx.agent,
        &fx.merchant,
        &2_000_000,
        &0,
        &sample_challenge(&env, 0x31),
    );
    assert_eq!(replay, Err(Ok(PolicyError::InvalidNonce)));
}

#[test]
fn test_07_owner_instant_revoke_blocks_agent_spend_and_owner_recovers_100_percent() {
    let env = setup_env(1_000, 1_700_000_000);
    let fx = setup_fixture(&env, 250_000_000);
    fx.client.init_policy(
        &fx.owner,
        &fx.agent,
        &fx.token_id,
        &50_000_000,
        &150_000_000,
        &100,
        &5_000,
        &vec![&env, fx.merchant.clone()],
        &DEFAULT_BURST_WINDOW_SECS,
        &DEFAULT_MAX_BURST_TXS,
    );
    fx.client.deposit(&fx.owner, &fx.agent, &250_000_000); // 25.0 XLM deposited

    // Agent spends 0.50 XLM legitimately before compromise
    fx.client.authorize_payment(
        &fx.agent,
        &fx.merchant,
        &5_000_000,
        &0,
        &sample_challenge(&env, 0x39),
    );

    // Owner triggers instant kill-switch
    let revoked_state = fx.client.revoke_session(&fx.owner, &fx.agent);
    assert!(revoked_state.revoked);
    assert!(revoked_state.paused);
    assert_eq!(revoked_state.vault_balance_stroops, 245_000_000);

    // Revoked agent CANNOT move even 1 stroop from the vault!
    let err = fx.client.try_authorize_payment(
        &fx.agent,
        &fx.merchant,
        &1,
        &1,
        &sample_challenge(&env, 0x40),
    );
    assert_eq!(err, Err(Ok(PolicyError::SessionRevoked)));
    assert_eq!(fx.token_client.balance(&fx.agent), 0);

    // Cannot unpause a permanently revoked session
    assert_eq!(
        fx.client.try_set_paused(&fx.owner, &fx.agent, &false),
        Err(Ok(PolicyError::SessionRevoked))
    );

    // Owner recovers exact remaining 24.50 XLM from revoked vault!
    let remaining = fx.client.withdraw_owner(&fx.owner, &fx.agent, &245_000_000);
    assert_eq!(remaining, 0);
    assert_eq!(fx.token_client.balance(&fx.owner), 245_000_000);
    assert_eq!(fx.token_client.balance(&fx.merchant), 5_000_000);
    assert_eq!(fx.token_client.balance(&fx.contract_id), 0);
}

#[test]
fn test_08_pause_and_resume_lifecycle() {
    let env = setup_env(1_000, 1_700_000_000);
    let fx = setup_fixture(&env, 100_000_000);
    fx.client.init_policy(
        &fx.owner,
        &fx.agent,
        &fx.token_id,
        &10_000_000,
        &50_000_000,
        &100,
        &5_000,
        &vec![&env, fx.merchant.clone()],
        &DEFAULT_BURST_WINDOW_SECS,
        &DEFAULT_MAX_BURST_TXS,
    );
    fx.client.deposit(&fx.owner, &fx.agent, &50_000_000);

    fx.client.set_paused(&fx.owner, &fx.agent, &true);
    assert_eq!(
        fx.client.try_authorize_payment(
            &fx.agent,
            &fx.merchant,
            &1_000_000,
            &0,
            &sample_challenge(&env, 0x50),
        ),
        Err(Ok(PolicyError::SessionPaused))
    );

    fx.client.set_paused(&fx.owner, &fx.agent, &false);
    let ok = fx.client.authorize_payment(
        &fx.agent,
        &fx.merchant,
        &1_000_000,
        &0,
        &sample_challenge(&env, 0x51),
    );
    assert_eq!(ok.amount_stroops, 1_000_000);
}

#[test]
fn test_09_ledger_window_rollover_resets_safely_without_cap_bypass() {
    let env = setup_env(1_000, 1_700_000_000);
    let fx = setup_fixture(&env, 500_000_000);
    fx.client.init_policy(
        &fx.owner,
        &fx.agent,
        &fx.token_id,
        &60_000_000,
        &100_000_000,
        &100,
        &5_000,
        &vec![&env, fx.merchant.clone()],
        &DEFAULT_BURST_WINDOW_SECS,
        &DEFAULT_MAX_BURST_TXS,
    );
    fx.client.deposit(&fx.owner, &fx.agent, &300_000_000);

    fx.client.authorize_payment(
        &fx.agent,
        &fx.merchant,
        &60_000_000,
        &0,
        &sample_challenge(&env, 0x60),
    );
    env.ledger().with_mut(|li| li.sequence_number = 1_099);
    let r1 = fx.client.authorize_payment(
        &fx.agent,
        &fx.merchant,
        &40_000_000,
        &1,
        &sample_challenge(&env, 0x61),
    );
    assert_eq!(r1.remaining_window_stroops, 0);

    assert_eq!(
        fx.client.try_authorize_payment(
            &fx.agent,
            &fx.merchant,
            &1,
            &2,
            &sample_challenge(&env, 0x62)
        ),
        Err(Ok(PolicyError::ExceedsWindowCap))
    );

    // Advance into window 3 at ledger 1250 -> aligns strictly to 1200
    env.ledger().with_mut(|li| li.sequence_number = 1_250);
    assert_eq!(
        fx.client.try_authorize_payment(
            &fx.agent,
            &fx.merchant,
            &60_000_001,
            &2,
            &sample_challenge(&env, 0x63)
        ),
        Err(Ok(PolicyError::ExceedsPerTxCap))
    );

    let r2 = fx.client.authorize_payment(
        &fx.agent,
        &fx.merchant,
        &60_000_000,
        &2,
        &sample_challenge(&env, 0x64),
    );
    assert_eq!(r2.remaining_window_stroops, 40_000_000);
    let state = fx.client.get_policy(&fx.agent);
    assert_eq!(state.window_start_ledger, 1_200);
    assert_eq!(state.total_spent_stroops, 160_000_000);

    env.ledger().with_mut(|li| li.sequence_number = 1_299);
    assert_eq!(
        fx.client.try_authorize_payment(
            &fx.agent,
            &fx.merchant,
            &50_000_000,
            &3,
            &sample_challenge(&env, 0x65)
        ),
        Err(Ok(PolicyError::ExceedsWindowCap))
    );
}

#[test]
fn test_10_unauthorized_owner_cannot_hijack_pause_update_revoke_deposit_or_withdraw() {
    let env = setup_env(1_000, 1_700_000_000);
    let fx = setup_fixture(&env, 100_000_000);
    let impostor = Address::generate(&env);
    fx.token_admin.mint(&impostor, &50_000_000);

    fx.client.init_policy(
        &fx.owner,
        &fx.agent,
        &fx.token_id,
        &10_000_000,
        &50_000_000,
        &100,
        &5_000,
        &vec![&env, fx.merchant.clone()],
        &DEFAULT_BURST_WINDOW_SECS,
        &DEFAULT_MAX_BURST_TXS,
    );
    fx.client.deposit(&fx.owner, &fx.agent, &50_000_000);

    assert_eq!(
        fx.client.try_revoke_session(&impostor, &fx.agent),
        Err(Ok(PolicyError::UnauthorizedOwner))
    );
    assert_eq!(
        fx.client.try_set_paused(&impostor, &fx.agent, &true),
        Err(Ok(PolicyError::UnauthorizedOwner))
    );
    assert_eq!(
        fx.client
            .try_update_allowlist(&impostor, &fx.agent, &vec![&env, impostor.clone()]),
        Err(Ok(PolicyError::UnauthorizedOwner))
    );
    assert_eq!(
        fx.client.try_deposit(&impostor, &fx.agent, &1_000_000),
        Err(Ok(PolicyError::UnauthorizedOwner))
    );
    assert_eq!(
        fx.client.try_withdraw_owner(&impostor, &fx.agent, &1_000_000),
        Err(Ok(PolicyError::UnauthorizedOwner))
    );
    assert_eq!(
        fx.client.try_init_policy(
            &impostor,
            &fx.agent,
            &fx.token_id,
            &999_000_000,
            &999_000_000,
            &100,
            &9_000,
            &vec![&env, impostor.clone()],
            &DEFAULT_BURST_WINDOW_SECS,
            &DEFAULT_MAX_BURST_TXS,
        ),
        Err(Ok(PolicyError::UnauthorizedOwner))
    );
    assert_eq!(fx.token_client.balance(&fx.contract_id), 50_000_000);
}

#[test]
fn test_11_invalid_config_zero_negative_and_self_delegation_rejected() {
    let env = setup_env(1_000, 1_700_000_000);
    let fx = setup_fixture(&env, 100_000_000);
    let allow = vec![&env, fx.merchant.clone()];

    assert_eq!(
        fx.client.try_init_policy(
            &fx.owner,
            &fx.owner,
            &fx.token_id,
            &10,
            &20,
            &10,
            &2_000,
            &allow,
            &60,
            &5
        ),
        Err(Ok(PolicyError::OwnerCannotBeAgent))
    );
    assert_eq!(
        fx.client.try_init_policy(
            &fx.owner,
            &fx.agent,
            &fx.token_id,
            &50,
            &40,
            &10,
            &2_000,
            &allow,
            &60,
            &5
        ),
        Err(Ok(PolicyError::InvalidPolicyConfig))
    );
    assert_eq!(
        fx.client.try_init_policy(
            &fx.owner,
            &fx.agent,
            &fx.token_id,
            &10,
            &20,
            &0,
            &2_000,
            &allow,
            &60,
            &5
        ),
        Err(Ok(PolicyError::InvalidPolicyConfig))
    );
    assert_eq!(
        fx.client.try_init_policy(
            &fx.owner,
            &fx.agent,
            &fx.token_id,
            &10,
            &20,
            &10,
            &1_000,
            &allow,
            &60,
            &5
        ),
        Err(Ok(PolicyError::InvalidPolicyConfig))
    );
    assert_eq!(
        fx.client.try_init_policy(
            &fx.owner,
            &fx.agent,
            &fx.token_id,
            &10,
            &20,
            &10,
            &2_000,
            &vec![&env],
            &60,
            &5
        ),
        Err(Ok(PolicyError::InvalidPolicyConfig))
    );
    // Zero burst window or zero burst max txs rejected
    assert_eq!(
        fx.client.try_init_policy(
            &fx.owner,
            &fx.agent,
            &fx.token_id,
            &10,
            &20,
            &10,
            &2_000,
            &allow,
            &0,
            &5
        ),
        Err(Ok(PolicyError::InvalidPolicyConfig))
    );
    assert_eq!(
        fx.client.try_init_policy(
            &fx.owner,
            &fx.agent,
            &fx.token_id,
            &10,
            &20,
            &10,
            &2_000,
            &allow,
            &60,
            &0
        ),
        Err(Ok(PolicyError::InvalidPolicyConfig))
    );

    fx.client.init_policy(
        &fx.owner,
        &fx.agent,
        &fx.token_id,
        &10,
        &20,
        &10,
        &2_000,
        &allow,
        &60,
        &5,
    );
    assert_eq!(
        fx.client.try_deposit(&fx.owner, &fx.agent, &0),
        Err(Ok(PolicyError::InvalidAmount))
    );
    assert_eq!(
        fx.client.try_withdraw_owner(&fx.owner, &fx.agent, &-1),
        Err(Ok(PolicyError::InvalidAmount))
    );
    assert_eq!(
        fx.client.try_authorize_payment(
            &fx.agent,
            &fx.merchant,
            &0,
            &0,
            &sample_challenge(&env, 0x70)
        ),
        Err(Ok(PolicyError::InvalidAmount))
    );
    assert_eq!(
        fx.client.try_authorize_payment(
            &fx.agent,
            &fx.merchant,
            &-5,
            &0,
            &sample_challenge(&env, 0x71)
        ),
        Err(Ok(PolicyError::InvalidAmount))
    );
}

#[test]
fn test_12_checked_arithmetic_overflow_guard() {
    let env = setup_env(1_000, 1_700_000_000);
    let fx = setup_fixture(&env, i128::MAX);

    fx.client.init_policy(
        &fx.owner,
        &fx.agent,
        &fx.token_id,
        &i128::MAX,
        &i128::MAX,
        &100,
        &5_000,
        &vec![&env, fx.merchant.clone()],
        &DEFAULT_BURST_WINDOW_SECS,
        &DEFAULT_MAX_BURST_TXS,
    );
    fx.client.deposit(&fx.owner, &fx.agent, &(i128::MAX - 10));

    fx.client.authorize_payment(
        &fx.agent,
        &fx.merchant,
        &(i128::MAX - 10),
        &0,
        &sample_challenge(&env, 0x80),
    );

    // Adding 11 stroops overflows i128 window spend -> clean ArithmeticOverflow without panic!
    let overflow_res = fx.client.try_authorize_payment(
        &fx.agent,
        &fx.merchant,
        &11,
        &1,
        &sample_challenge(&env, 0x81),
    );
    assert_eq!(overflow_res, Err(Ok(PolicyError::ArithmeticOverflow)));
}

#[test]
fn test_13_preview_authorize_is_pure_and_matches_real_receipt_1_to_1() {
    let env = setup_env(1_500, 1_700_000_000);
    let fx = setup_fixture(&env, 200_000_000);
    fx.client.init_policy(
        &fx.owner,
        &fx.agent,
        &fx.token_id,
        &50_000_000,
        &100_000_000,
        &100,
        &5_000,
        &vec![&env, fx.merchant.clone()],
        &60,
        &1,
    );
    fx.client.deposit(&fx.owner, &fx.agent, &15_000_000);

    // Preview detects #15 InsufficientVaultBalance identically to authorize_payment
    assert_eq!(
        fx.client.try_preview_authorize(
            &fx.agent,
            &fx.merchant,
            &20_000_000,
            &0,
            &sample_challenge(&env, 0x98),
        ),
        Err(Ok(PolicyError::InsufficientVaultBalance))
    );

    let challenge = sample_challenge(&env, 0x99);
    let preview = fx
        .client
        .preview_authorize(&fx.agent, &fx.merchant, &12_345_678, &0, &challenge);
    assert_eq!(fx.client.get_policy(&fx.agent).expected_nonce, 0);
    assert_eq!(fx.client.get_vault_balance(&fx.agent), 15_000_000);
    assert_eq!(fx.token_client.balance(&fx.merchant), 0);

    let real = fx
        .client
        .authorize_payment(&fx.agent, &fx.merchant, &12_345_678, &0, &challenge);
    assert_eq!(preview, real);

    // Preview detects #16 ChallengeAlreadySettled identically to authorize_payment
    assert_eq!(
        fx.client
            .try_preview_authorize(&fx.agent, &fx.merchant, &1_000_000, &1, &challenge),
        Err(Ok(PolicyError::ChallengeAlreadySettled))
    );

    // Preview detects #17 BurstRateLimitExceeded identically to authorize_payment
    assert_eq!(
        fx.client.try_preview_authorize(
            &fx.agent,
            &fx.merchant,
            &1_000_000,
            &1,
            &sample_challenge(&env, 0x9A),
        ),
        Err(Ok(PolicyError::BurstRateLimitExceeded))
    );
}

#[test]
fn test_14_re_init_preserves_vault_balance_and_nonce_and_rejects_token_swap() {
    let env = setup_env(1_000, 1_700_000_000);
    let fx = setup_fixture(&env, 200_000_000);
    let m2 = Address::generate(&env);
    let other_token = env.register_stellar_asset_contract_v2(Address::generate(&env)).address();

    fx.client.init_policy(
        &fx.owner,
        &fx.agent,
        &fx.token_id,
        &10_000_000,
        &30_000_000,
        &100,
        &5_000,
        &vec![&env, fx.merchant.clone()],
        &DEFAULT_BURST_WINDOW_SECS,
        &DEFAULT_MAX_BURST_TXS,
    );
    fx.client.deposit(&fx.owner, &fx.agent, &100_000_000);
    fx.client.authorize_payment(
        &fx.agent,
        &fx.merchant,
        &5_000_000,
        &0,
        &sample_challenge(&env, 0xA1),
    );

    // Owner rotates allowlist to m2
    fx.client
        .update_allowlist(&fx.owner, &fx.agent, &vec![&env, m2.clone()]);
    assert_eq!(
        fx.client.try_authorize_payment(
            &fx.agent,
            &fx.merchant,
            &1_000_000,
            &1,
            &sample_challenge(&env, 0xA2)
        ),
        Err(Ok(PolicyError::RecipientNotAllowed))
    );

    // Guardrail 3: Re-initializing with a DIFFERENT token MUST fail (prevents cross-token vault corruption!)
    assert_eq!(
        fx.client.try_init_policy(
            &fx.owner,
            &fx.agent,
            &other_token,
            &15_000_000,
            &45_000_000,
            &100,
            &6_000,
            &vec![&env, m2.clone()],
            &DEFAULT_BURST_WINDOW_SECS,
            &DEFAULT_MAX_BURST_TXS,
        ),
        Err(Ok(PolicyError::InvalidPolicyConfig))
    );

    // Re-init with SAME token preserves vault balance (95 XLM) & monotonic nonce (1)
    fx.client.revoke_session(&fx.owner, &fx.agent);
    let renewed = fx.client.init_policy(
        &fx.owner,
        &fx.agent,
        &fx.token_id,
        &15_000_000,
        &45_000_000,
        &100,
        &6_000,
        &vec![&env, m2.clone()],
        &DEFAULT_BURST_WINDOW_SECS,
        &DEFAULT_MAX_BURST_TXS,
    );
    assert_eq!(renewed.expected_nonce, 1);
    assert_eq!(renewed.vault_balance_stroops, 95_000_000);
    assert!(!renewed.revoked);

    // Replay of nonce 0 fails
    assert_eq!(
        fx.client.try_authorize_payment(
            &fx.agent,
            &m2,
            &5_000_000,
            &0,
            &sample_challenge(&env, 0xA1)
        ),
        Err(Ok(PolicyError::InvalidNonce))
    );
    // Nonce 1 succeeds from preserved vault balance
    let ok = fx.client.authorize_payment(
        &fx.agent,
        &m2,
        &5_000_000,
        &1,
        &sample_challenge(&env, 0xA3),
    );
    assert_eq!(ok.nonce, 1);
    assert_eq!(ok.vault_balance_after_stroops, 90_000_000);
    assert_eq!(fx.token_client.balance(&m2), 5_000_000);
}

#[test]
fn test_15_explicit_auth_enforcement_without_mock() {
    let env = Env::default();
    env.ledger().with_mut(|li| {
        li.sequence_number = 1_000;
        li.timestamp = 1_700_000_000;
    });
    let contract_id = env.register(StellarGatePolicyGuard, ());
    let client = StellarGatePolicyGuardClient::new(&env, &contract_id);
    let sac = env.register_stellar_asset_contract_v2(Address::generate(&env));

    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);

    let unauth = client.try_init_policy(
        &owner,
        &agent,
        &sac.address(),
        &10_000_000,
        &50_000_000,
        &100,
        &5_000,
        &vec![&env, merchant],
        &60,
        &5,
    );
    assert!(unauth.is_err());
}

#[test]
fn test_16_cross_stack_golden_receipt_hash_vector() {
    let env = setup_env(6_461_706, 1_700_000_000);
    let contract_id = env.register(StellarGatePolicyGuard, ());
    let client = StellarGatePolicyGuardClient::new(&env, &contract_id);

    let challenge = BytesN::from_array(&env, &[0x42u8; 32]);
    let hash = client.compute_receipt_hash(&0, &5_000_000, &6_461_706, &challenge);
    let expected: [u8; 32] = [
        0xcd, 0xff, 0x6d, 0xff, 0x23, 0xbb, 0x64, 0x8a, 0x55, 0xbb, 0x33, 0x9a, 0xcc, 0x7b, 0xdc,
        0xf3, 0x2c, 0xf5, 0xbb, 0x91, 0xbb, 0x0a, 0x6d, 0xee, 0x0c, 0x09, 0xe6, 0xa1, 0x87, 0xbb,
        0x95, 0x9d,
    ];
    assert_eq!(hash.to_array(), expected);
}

#[test]
fn test_17_reject_insufficient_vault_balance_without_mutating_state() {
    let env = setup_env(1_000, 1_700_000_000);
    let fx = setup_fixture(&env, 100_000_000);
    fx.client.init_policy(
        &fx.owner,
        &fx.agent,
        &fx.token_id,
        &50_000_000,
        &150_000_000,
        &100,
        &5_000,
        &vec![&env, fx.merchant.clone()],
        &DEFAULT_BURST_WINDOW_SECS,
        &DEFAULT_MAX_BURST_TXS,
    );
    // Deposit only 0.40 XLM into vault
    fx.client.deposit(&fx.owner, &fx.agent, &4_000_000);

    // Try spending 0.50 XLM (within 5 XLM cap, but exceeds 0.40 XLM vault balance!)
    let res = fx.client.try_authorize_payment(
        &fx.agent,
        &fx.merchant,
        &5_000_000,
        &0,
        &sample_challenge(&env, 0xB1),
    );
    assert_eq!(res, Err(Ok(PolicyError::InsufficientVaultBalance)));

    // Nonce, spend, and vault balance untouched
    let st = fx.client.get_policy(&fx.agent);
    assert_eq!(st.expected_nonce, 0);
    assert_eq!(st.vault_balance_stroops, 4_000_000);
    assert_eq!(fx.token_client.balance(&fx.merchant), 0);

    // Owner attempting to withdraw more than vault balance also fails cleanly with #15
    assert_eq!(
        fx.client.try_withdraw_owner(&fx.owner, &fx.agent, &4_000_001),
        Err(Ok(PolicyError::InsufficientVaultBalance))
    );
}

#[test]
fn test_18_exactly_once_challenge_lock_blocks_duplicate_retry_even_with_next_nonce() {
    let env = setup_env(1_000, 1_700_000_000);
    let fx = setup_fixture(&env, 100_000_000);
    fx.client.init_policy(
        &fx.owner,
        &fx.agent,
        &fx.token_id,
        &50_000_000,
        &150_000_000,
        &100,
        &5_000,
        &vec![&env, fx.merchant.clone()],
        &DEFAULT_BURST_WINDOW_SECS,
        &DEFAULT_MAX_BURST_TXS,
    );
    fx.client.deposit(&fx.owner, &fx.agent, &50_000_000);

    let invoice_hash = sample_challenge(&env, 0xC1);
    let r1 = fx.client.authorize_payment(
        &fx.agent,
        &fx.merchant,
        &5_000_000,
        &0,
        &invoice_hash,
    );
    assert_eq!(r1.amount_stroops, 5_000_000);
    assert_eq!(fx.token_client.balance(&fx.merchant), 5_000_000);

    // Agent retries same x402 invoice after network timeout with incremented valid nonce=1 -> BLOCKED (#16)!
    let dup = fx.client.try_authorize_payment(
        &fx.agent,
        &fx.merchant,
        &5_000_000,
        &1,
        &invoice_hash,
    );
    assert_eq!(dup, Err(Ok(PolicyError::ChallengeAlreadySettled)));
    assert_eq!(fx.token_client.balance(&fx.merchant), 5_000_000);
    assert_eq!(fx.client.get_policy(&fx.agent).expected_nonce, 1);

    // Merchant or recovery client can query settled receipt on-chain
    assert_eq!(
        fx.client.get_settlement_receipt(&fx.agent, &invoice_hash),
        r1
    );
    assert_eq!(
        fx.client
            .try_get_settlement_receipt(&fx.agent, &sample_challenge(&env, 0xC2)),
        Err(Ok(PolicyError::SessionNotFound))
    );
}

#[test]
fn test_19_on_chain_burst_rate_limit_trips_and_resets_after_burst_window() {
    let env = setup_env(1_000, 1_700_000_000);
    let fx = setup_fixture(&env, 200_000_000);
    // Max 2 payments per 60-second burst window
    fx.client.init_policy(
        &fx.owner,
        &fx.agent,
        &fx.token_id,
        &50_000_000,
        &150_000_000,
        &100,
        &5_000,
        &vec![&env, fx.merchant.clone()],
        &60,
        &2,
    );
    fx.client.deposit(&fx.owner, &fx.agent, &100_000_000);

    fx.client.authorize_payment(
        &fx.agent,
        &fx.merchant,
        &1_000_000,
        &0,
        &sample_challenge(&env, 0xD1),
    );
    env.ledger().with_mut(|li| li.timestamp = 1_700_000_020);
    fx.client.authorize_payment(
        &fx.agent,
        &fx.merchant,
        &1_000_000,
        &1,
        &sample_challenge(&env, 0xD2),
    );

    // 3rd payment within 60s -> blocked with BurstRateLimitExceeded (#17)
    env.ledger().with_mut(|li| li.timestamp = 1_700_000_059);
    assert_eq!(
        fx.client.try_authorize_payment(
            &fx.agent,
            &fx.merchant,
            &1_000_000,
            &2,
            &sample_challenge(&env, 0xD3),
        ),
        Err(Ok(PolicyError::BurstRateLimitExceeded))
    );

    // At exactly +60s, burst window resets and payment succeeds!
    env.ledger().with_mut(|li| li.timestamp = 1_700_000_060);
    let r3 = fx.client.authorize_payment(
        &fx.agent,
        &fx.merchant,
        &1_000_000,
        &2,
        &sample_challenge(&env, 0xD3),
    );
    assert_eq!(r3.nonce, 2);
    assert_eq!(fx.client.get_policy(&fx.agent).burst_tx_count, 1);
}

#[test]
fn test_20_multi_agent_vault_isolation_prevents_cross_session_drain() {
    let env = setup_env(1_000, 1_700_000_000);
    let fx = setup_fixture(&env, 300_000_000);
    let probe_agent = Address::generate(&env);

    // Session A: primary agent with 10 XLM vault
    fx.client.init_policy(
        &fx.owner,
        &fx.agent,
        &fx.token_id,
        &50_000_000,
        &100_000_000,
        &100,
        &5_000,
        &vec![&env, fx.merchant.clone()],
        &60,
        &5,
    );
    fx.client.deposit(&fx.owner, &fx.agent, &100_000_000);

    // Session B: probe agent with 1 XLM vault
    fx.client.init_policy(
        &fx.owner,
        &probe_agent,
        &fx.token_id,
        &50_000_000,
        &100_000_000,
        &100,
        &5_000,
        &vec![&env, fx.merchant.clone()],
        &60,
        &5,
    );
    fx.client.deposit(&fx.owner, &probe_agent, &10_000_000);

    // Total contract SAC balance is 11 XLM, yet probe_agent CANNOT spend 2 XLM (isolated to its own 1 XLM vault!)
    assert_eq!(fx.token_client.balance(&fx.contract_id), 110_000_000);
    assert_eq!(
        fx.client.try_authorize_payment(
            &probe_agent,
            &fx.merchant,
            &20_000_000,
            &0,
            &sample_challenge(&env, 0xE1),
        ),
        Err(Ok(PolicyError::InsufficientVaultBalance))
    );

    // Revoking primary agent does NOT affect active probe_agent
    fx.client.revoke_session(&fx.owner, &fx.agent);
    let ok = fx.client.authorize_payment(
        &probe_agent,
        &fx.merchant,
        &1_000_000,
        &0,
        &sample_challenge(&env, 0xE2),
    );
    assert_eq!(ok.vault_balance_after_stroops, 9_000_000);
    assert_eq!(fx.client.get_vault_balance(&fx.agent), 100_000_000);
}

#[test]
fn test_21_allowlist_too_large_rejected_on_init_and_update() {
    let env = setup_env(1_000, 1_700_000_000);
    let fx = setup_fixture(&env, 50_000_000);

    let mut oversized = Vec::new(&env);
    for _ in 0..=MAX_ALLOWED_RECIPIENTS {
        oversized.push_back(Address::generate(&env));
    }
    assert_eq!(
        fx.client.try_init_policy(
            &fx.owner,
            &fx.agent,
            &fx.token_id,
            &10_000_000,
            &50_000_000,
            &100,
            &5_000,
            &oversized,
            &60,
            &5,
        ),
        Err(Ok(PolicyError::AllowlistTooLarge))
    );

    fx.client.init_policy(
        &fx.owner,
        &fx.agent,
        &fx.token_id,
        &10_000_000,
        &50_000_000,
        &100,
        &5_000,
        &vec![&env, fx.merchant.clone()],
        &60,
        &5,
    );
    assert_eq!(
        fx.client
            .try_update_allowlist(&fx.owner, &fx.agent, &oversized),
        Err(Ok(PolicyError::AllowlistTooLarge))
    );
}

#[test]
fn test_22_owner_withdraw_allowed_while_paused_and_partial_topups_accumulate() {
    let env = setup_env(1_000, 1_700_000_000);
    let fx = setup_fixture(&env, 100_000_000);
    fx.client.init_policy(
        &fx.owner,
        &fx.agent,
        &fx.token_id,
        &10_000_000,
        &50_000_000,
        &100,
        &5_000,
        &vec![&env, fx.merchant.clone()],
        &60,
        &5,
    );

    assert_eq!(fx.client.deposit(&fx.owner, &fx.agent, &15_000_000), 15_000_000);
    assert_eq!(fx.client.deposit(&fx.owner, &fx.agent, &25_000_000), 40_000_000);

    fx.client.set_paused(&fx.owner, &fx.agent, &true);
    assert_eq!(
        fx.client.withdraw_owner(&fx.owner, &fx.agent, &10_000_000),
        30_000_000
    );
    assert_eq!(fx.token_client.balance(&fx.owner), 70_000_000);
    assert_eq!(fx.token_client.balance(&fx.contract_id), 30_000_000);
}

#[test]
fn test_23_missing_session_errors_across_all_entrypoints() {
    let env = setup_env(1_000, 1_700_000_000);
    let fx = setup_fixture(&env, 10_000_000);
    let ghost = Address::generate(&env);

    assert_eq!(
        fx.client.try_get_policy(&ghost),
        Err(Ok(PolicyError::SessionNotFound))
    );
    assert_eq!(
        fx.client.try_get_vault_balance(&ghost),
        Err(Ok(PolicyError::SessionNotFound))
    );
    assert_eq!(
        fx.client.try_deposit(&fx.owner, &ghost, &1_000_000),
        Err(Ok(PolicyError::SessionNotFound))
    );
    assert_eq!(
        fx.client.try_withdraw_owner(&fx.owner, &ghost, &1_000_000),
        Err(Ok(PolicyError::SessionNotFound))
    );
    assert_eq!(
        fx.client.try_authorize_payment(
            &ghost,
            &fx.merchant,
            &1_000_000,
            &0,
            &sample_challenge(&env, 0xF1),
        ),
        Err(Ok(PolicyError::SessionNotFound))
    );
}

#[test]
fn test_24_multi_token_support_usdc_like_sac_session_coexists_with_xlm_session() {
    let env = setup_env(1_000, 1_700_000_000);
    let fx = setup_fixture(&env, 100_000_000);

    // Register a second SEP-41 asset (e.g., Testnet USDC SAC) for a second agent
    let usdc_sac = env.register_stellar_asset_contract_v2(Address::generate(&env));
    let usdc_id = usdc_sac.address();
    let usdc_client = token::Client::new(&env, &usdc_id);
    let usdc_admin = token::StellarAssetClient::new(&env, &usdc_id);
    let usdc_agent = Address::generate(&env);
    usdc_admin.mint(&fx.owner, &50_000_000);

    fx.client.init_policy(
        &fx.owner,
        &fx.agent,
        &fx.token_id,
        &50_000_000,
        &100_000_000,
        &100,
        &5_000,
        &vec![&env, fx.merchant.clone()],
        &60,
        &5,
    );
    fx.client.deposit(&fx.owner, &fx.agent, &20_000_000);

    fx.client.init_policy(
        &fx.owner,
        &usdc_agent,
        &usdc_id,
        &50_000_000,
        &100_000_000,
        &100,
        &5_000,
        &vec![&env, fx.merchant.clone()],
        &60,
        &5,
    );
    fx.client.deposit(&fx.owner, &usdc_agent, &30_000_000);

    // Settle both assets independently to the same merchant
    fx.client.authorize_payment(
        &fx.agent,
        &fx.merchant,
        &5_000_000,
        &0,
        &sample_challenge(&env, 0xF2),
    );
    fx.client.authorize_payment(
        &usdc_agent,
        &fx.merchant,
        &12_000_000,
        &0,
        &sample_challenge(&env, 0xF3),
    );

    assert_eq!(fx.token_client.balance(&fx.merchant), 5_000_000);
    assert_eq!(usdc_client.balance(&fx.merchant), 12_000_000);
    assert_eq!(fx.client.get_vault_balance(&fx.agent), 15_000_000);
    assert_eq!(fx.client.get_vault_balance(&usdc_agent), 18_000_000);
}
