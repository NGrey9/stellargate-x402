#![cfg(test)]

use super::*;
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    vec, Address, BytesN, Env,
};

fn setup_env(start_ledger: u32) -> Env {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|li| {
        li.sequence_number = start_ledger;
    });
    env
}

fn sample_challenge(env: &Env, tag: u8) -> BytesN<32> {
    BytesN::from_array(env, &[tag; 32])
}

#[test]
fn test_01_happy_path_init_and_authorize_payment() {
    let env = setup_env(1_000);
    let contract_id = env.register(StellarGatePolicyGuard, ());
    let client = StellarGatePolicyGuardClient::new(&env, &contract_id);

    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);
    let allowlist = vec![&env, merchant.clone()];

    // 5 XLM per-tx cap, 15 XLM window cap across 100 ledgers, expires at ledger 5000
    let state = client.init_policy(
        &owner,
        &agent,
        &50_000_000,
        &150_000_000,
        &100,
        &5_000,
        &allowlist,
    );
    assert_eq!(state.expected_nonce, 0);
    assert_eq!(state.window_spent_stroops, 0);
    assert!(!state.paused);
    assert!(!state.revoked);

    let challenge = sample_challenge(&env, 0xAB);
    let receipt = client.authorize_payment(&agent, &merchant, &25_000_000, &0, &challenge);

    assert_eq!(receipt.amount_stroops, 25_000_000);
    assert_eq!(receipt.nonce, 0);
    assert_eq!(receipt.ledger, 1_000);
    assert_eq!(receipt.remaining_window_stroops, 125_000_000);

    let expected_hash = client.compute_receipt_hash(&0, &25_000_000, &1_000, &challenge);
    assert_eq!(receipt.receipt_hash, expected_hash);

    let updated = client.get_policy(&agent);
    assert_eq!(updated.expected_nonce, 1);
    assert_eq!(updated.tx_count, 1);
    assert_eq!(updated.window_spent_stroops, 25_000_000);
    assert_eq!(updated.total_spent_stroops, 25_000_000);
}

#[test]
fn test_02_reject_exceeds_per_tx_cap() {
    let env = setup_env(1_000);
    let contract_id = env.register(StellarGatePolicyGuard, ());
    let client = StellarGatePolicyGuardClient::new(&env, &contract_id);

    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);
    client.init_policy(
        &owner,
        &agent,
        &10_000_000,
        &50_000_000,
        &100,
        &5_000,
        &vec![&env, merchant.clone()],
    );

    let res = client.try_authorize_payment(
        &agent,
        &merchant,
        &10_000_001,
        &0,
        &sample_challenge(&env, 0x01),
    );
    assert_eq!(res, Err(Ok(PolicyError::ExceedsPerTxCap)));

    // State must remain completely unchanged on rejected attempt
    let state = client.get_policy(&agent);
    assert_eq!(state.expected_nonce, 0);
    assert_eq!(state.window_spent_stroops, 0);
}

#[test]
fn test_03_reject_exceeds_window_cap() {
    let env = setup_env(2_000);
    let contract_id = env.register(StellarGatePolicyGuard, ());
    let client = StellarGatePolicyGuardClient::new(&env, &contract_id);

    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);
    // 5 XLM per tx, 8 XLM per window
    client.init_policy(
        &owner,
        &agent,
        &50_000_000,
        &80_000_000,
        &100,
        &5_000,
        &vec![&env, merchant.clone()],
    );

    // First tx: 5 XLM passes (3 XLM remaining in window)
    let r1 = client.authorize_payment(
        &agent,
        &merchant,
        &50_000_000,
        &0,
        &sample_challenge(&env, 0x11),
    );
    assert_eq!(r1.remaining_window_stroops, 30_000_000);

    // Second tx: 4 XLM passes per_tx_cap but exceeds remaining 3 XLM window cap!
    let r2 = client.try_authorize_payment(
        &agent,
        &merchant,
        &40_000_000,
        &1,
        &sample_challenge(&env, 0x12),
    );
    assert_eq!(r2, Err(Ok(PolicyError::ExceedsWindowCap)));

    // Third tx: exactly 3 XLM succeeds and exhausts the window to 0 remaining
    let r3 = client.authorize_payment(
        &agent,
        &merchant,
        &30_000_000,
        &1,
        &sample_challenge(&env, 0x13),
    );
    assert_eq!(r3.remaining_window_stroops, 0);
}

#[test]
fn test_04_reject_unauthorized_recipient_prompt_injection() {
    let env = setup_env(1_000);
    let contract_id = env.register(StellarGatePolicyGuard, ());
    let client = StellarGatePolicyGuardClient::new(&env, &contract_id);

    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let trusted_api = Address::generate(&env);
    let attacker_wallet = Address::generate(&env);

    client.init_policy(
        &owner,
        &agent,
        &20_000_000,
        &100_000_000,
        &100,
        &5_000,
        &vec![&env, trusted_api],
    );

    let res = client.try_authorize_payment(
        &agent,
        &attacker_wallet,
        &1_000_000,
        &0,
        &sample_challenge(&env, 0xDE),
    );
    assert_eq!(res, Err(Ok(PolicyError::RecipientNotAllowed)));
}

#[test]
fn test_05_reject_expired_session() {
    let env = setup_env(1_000);
    let contract_id = env.register(StellarGatePolicyGuard, ());
    let client = StellarGatePolicyGuardClient::new(&env, &contract_id);

    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);

    client.init_policy(
        &owner,
        &agent,
        &10_000_000,
        &30_000_000,
        &50,
        &1_200,
        &vec![&env, merchant.clone()],
    );

    // Exactly at expiry ledger still allowed
    env.ledger().with_mut(|li| li.sequence_number = 1_200);
    let ok = client.authorize_payment(
        &agent,
        &merchant,
        &5_000_000,
        &0,
        &sample_challenge(&env, 0x20),
    );
    assert_eq!(ok.ledger, 1_200);

    // One ledger past expiry must fail hard
    env.ledger().with_mut(|li| li.sequence_number = 1_201);
    let err = client.try_authorize_payment(
        &agent,
        &merchant,
        &1_000_000,
        &1,
        &sample_challenge(&env, 0x21),
    );
    assert_eq!(err, Err(Ok(PolicyError::SessionExpired)));
}

#[test]
fn test_06_reject_replay_and_out_of_order_nonce() {
    let env = setup_env(1_000);
    let contract_id = env.register(StellarGatePolicyGuard, ());
    let client = StellarGatePolicyGuardClient::new(&env, &contract_id);

    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);
    client.init_policy(
        &owner,
        &agent,
        &10_000_000,
        &50_000_000,
        &100,
        &5_000,
        &vec![&env, merchant.clone()],
    );

    // Skipping nonce 0 -> rejected
    let skip = client.try_authorize_payment(
        &agent,
        &merchant,
        &2_000_000,
        &1,
        &sample_challenge(&env, 0x30),
    );
    assert_eq!(skip, Err(Ok(PolicyError::InvalidNonce)));

    // Nonce 0 succeeds
    client.authorize_payment(
        &agent,
        &merchant,
        &2_000_000,
        &0,
        &sample_challenge(&env, 0x31),
    );

    // Replaying nonce 0 -> rejected
    let replay = client.try_authorize_payment(
        &agent,
        &merchant,
        &2_000_000,
        &0,
        &sample_challenge(&env, 0x31),
    );
    assert_eq!(replay, Err(Ok(PolicyError::InvalidNonce)));
}

#[test]
fn test_07_owner_instant_revoke_blocks_subsequent_payments_and_pause() {
    let env = setup_env(1_000);
    let contract_id = env.register(StellarGatePolicyGuard, ());
    let client = StellarGatePolicyGuardClient::new(&env, &contract_id);

    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);
    client.init_policy(
        &owner,
        &agent,
        &10_000_000,
        &50_000_000,
        &100,
        &5_000,
        &vec![&env, merchant.clone()],
    );

    let revoked_state = client.revoke_session(&owner, &agent);
    assert!(revoked_state.revoked);
    assert!(revoked_state.paused);

    let err = client.try_authorize_payment(
        &agent,
        &merchant,
        &1_000_000,
        &0,
        &sample_challenge(&env, 0x40),
    );
    assert_eq!(err, Err(Ok(PolicyError::SessionRevoked)));

    // Cannot unpause a permanently revoked session
    let unpause = client.try_set_paused(&owner, &agent, &false);
    assert_eq!(unpause, Err(Ok(PolicyError::SessionRevoked)));
}

#[test]
fn test_08_pause_and_resume_lifecycle() {
    let env = setup_env(1_000);
    let contract_id = env.register(StellarGatePolicyGuard, ());
    let client = StellarGatePolicyGuardClient::new(&env, &contract_id);

    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);
    client.init_policy(
        &owner,
        &agent,
        &10_000_000,
        &50_000_000,
        &100,
        &5_000,
        &vec![&env, merchant.clone()],
    );

    client.set_paused(&owner, &agent, &true);
    let paused_err = client.try_authorize_payment(
        &agent,
        &merchant,
        &1_000_000,
        &0,
        &sample_challenge(&env, 0x50),
    );
    assert_eq!(paused_err, Err(Ok(PolicyError::SessionPaused)));

    client.set_paused(&owner, &agent, &false);
    let ok = client.authorize_payment(
        &agent,
        &merchant,
        &1_000_000,
        &0,
        &sample_challenge(&env, 0x51),
    );
    assert_eq!(ok.amount_stroops, 1_000_000);
}

#[test]
fn test_09_ledger_window_rollover_resets_safely_without_cap_bypass() {
    let env = setup_env(1_000);
    let contract_id = env.register(StellarGatePolicyGuard, ());
    let client = StellarGatePolicyGuardClient::new(&env, &contract_id);

    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);
    // per_tx = 6 XLM, window_cap = 10 XLM, window = 100 ledgers (start = 1000)
    client.init_policy(
        &owner,
        &agent,
        &60_000_000,
        &100_000_000,
        &100,
        &5_000,
        &vec![&env, merchant.clone()],
    );

    // Spend 6 XLM at ledger 1000, 4 XLM at ledger 1099 -> window exhausted
    client.authorize_payment(
        &agent,
        &merchant,
        &60_000_000,
        &0,
        &sample_challenge(&env, 0x60),
    );
    env.ledger().with_mut(|li| li.sequence_number = 1_099);
    let r1 = client.authorize_payment(
        &agent,
        &merchant,
        &40_000_000,
        &1,
        &sample_challenge(&env, 0x61),
    );
    assert_eq!(r1.remaining_window_stroops, 0);

    // Still at ledger 1099 -> 1 stroop fails
    assert_eq!(
        client.try_authorize_payment(&agent, &merchant, &1, &2, &sample_challenge(&env, 0x62)),
        Err(Ok(PolicyError::ExceedsWindowCap))
    );

    // Advance into window 3 at ledger 1250 -> window_start aligns strictly to 1200 (not 1250!)
    env.ledger().with_mut(|li| li.sequence_number = 1_250);
    // Attempting > per_tx_cap right after reset still fails!
    assert_eq!(
        client.try_authorize_payment(
            &agent,
            &merchant,
            &60_000_001,
            &2,
            &sample_challenge(&env, 0x63)
        ),
        Err(Ok(PolicyError::ExceedsPerTxCap))
    );

    // Spend 6 XLM at ledger 1250 -> succeeds, aligned window_start_ledger == 1200
    let r2 = client.authorize_payment(
        &agent,
        &merchant,
        &60_000_000,
        &2,
        &sample_challenge(&env, 0x64),
    );
    assert_eq!(r2.remaining_window_stroops, 40_000_000);
    let state = client.get_policy(&agent);
    assert_eq!(state.window_start_ledger, 1_200);
    assert_eq!(state.total_spent_stroops, 160_000_000);

    // At ledger 1299 (still inside [1200, 1300)), spending 5 XLM must be blocked!
    env.ledger().with_mut(|li| li.sequence_number = 1_299);
    assert_eq!(
        client.try_authorize_payment(
            &agent,
            &merchant,
            &50_000_000,
            &3,
            &sample_challenge(&env, 0x65)
        ),
        Err(Ok(PolicyError::ExceedsWindowCap))
    );
}

#[test]
fn test_10_unauthorized_owner_cannot_hijack_pause_update_or_revoke() {
    let env = setup_env(1_000);
    let contract_id = env.register(StellarGatePolicyGuard, ());
    let client = StellarGatePolicyGuardClient::new(&env, &contract_id);

    let owner = Address::generate(&env);
    let impostor = Address::generate(&env);
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);

    client.init_policy(
        &owner,
        &agent,
        &10_000_000,
        &50_000_000,
        &100,
        &5_000,
        &vec![&env, merchant.clone()],
    );

    assert_eq!(
        client.try_revoke_session(&impostor, &agent),
        Err(Ok(PolicyError::UnauthorizedOwner))
    );
    assert_eq!(
        client.try_set_paused(&impostor, &agent, &true),
        Err(Ok(PolicyError::UnauthorizedOwner))
    );
    assert_eq!(
        client.try_update_allowlist(&impostor, &agent, &vec![&env, impostor.clone()]),
        Err(Ok(PolicyError::UnauthorizedOwner))
    );
    assert_eq!(
        client.try_init_policy(
            &impostor,
            &agent,
            &999_000_000,
            &999_000_000,
            &100,
            &9_000,
            &vec![&env, impostor.clone()],
        ),
        Err(Ok(PolicyError::UnauthorizedOwner))
    );
}

#[test]
fn test_11_invalid_config_zero_negative_and_self_delegation_rejected() {
    let env = setup_env(1_000);
    let contract_id = env.register(StellarGatePolicyGuard, ());
    let client = StellarGatePolicyGuardClient::new(&env, &contract_id);

    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);
    let allow = vec![&env, merchant.clone()];

    // Owner == Agent
    assert_eq!(
        client.try_init_policy(&owner, &owner, &10, &20, &10, &2_000, &allow),
        Err(Ok(PolicyError::OwnerCannotBeAgent))
    );
    // window_cap < per_tx_cap
    assert_eq!(
        client.try_init_policy(&owner, &agent, &50, &40, &10, &2_000, &allow),
        Err(Ok(PolicyError::InvalidPolicyConfig))
    );
    // zero window_ledgers
    assert_eq!(
        client.try_init_policy(&owner, &agent, &10, &20, &0, &2_000, &allow),
        Err(Ok(PolicyError::InvalidPolicyConfig))
    );
    // expired at init
    assert_eq!(
        client.try_init_policy(&owner, &agent, &10, &20, &10, &1_000, &allow),
        Err(Ok(PolicyError::InvalidPolicyConfig))
    );
    // empty allowlist
    assert_eq!(
        client.try_init_policy(&owner, &agent, &10, &20, &10, &2_000, &vec![&env]),
        Err(Ok(PolicyError::InvalidPolicyConfig))
    );

    // Valid init then non-positive amount rejected
    client.init_policy(&owner, &agent, &10, &20, &10, &2_000, &allow);
    assert_eq!(
        client.try_authorize_payment(&agent, &merchant, &0, &0, &sample_challenge(&env, 0x70)),
        Err(Ok(PolicyError::InvalidAmount))
    );
    assert_eq!(
        client.try_authorize_payment(&agent, &merchant, &-5, &0, &sample_challenge(&env, 0x71)),
        Err(Ok(PolicyError::InvalidAmount))
    );
}

#[test]
fn test_12_checked_arithmetic_overflow_guard() {
    let env = setup_env(1_000);
    let contract_id = env.register(StellarGatePolicyGuard, ());
    let client = StellarGatePolicyGuardClient::new(&env, &contract_id);

    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);

    // Configure extreme i128::MAX caps to exercise checked_add overflow protection
    client.init_policy(
        &owner,
        &agent,
        &i128::MAX,
        &i128::MAX,
        &100,
        &5_000,
        &vec![&env, merchant.clone()],
    );

    client.authorize_payment(
        &agent,
        &merchant,
        &(i128::MAX - 10),
        &0,
        &sample_challenge(&env, 0x80),
    );

    // Adding 11 stroops overflows i128 -> must return ArithmeticOverflow cleanly without panicking!
    let overflow_res = client.try_authorize_payment(
        &agent,
        &merchant,
        &11,
        &1,
        &sample_challenge(&env, 0x81),
    );
    assert_eq!(overflow_res, Err(Ok(PolicyError::ArithmeticOverflow)));
}

#[test]
fn test_13_preview_authorize_is_pure_and_matches_real_receipt() {
    let env = setup_env(1_500);
    let contract_id = env.register(StellarGatePolicyGuard, ());
    let client = StellarGatePolicyGuardClient::new(&env, &contract_id);

    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);
    client.init_policy(
        &owner,
        &agent,
        &50_000_000,
        &100_000_000,
        &100,
        &5_000,
        &vec![&env, merchant.clone()],
    );

    let challenge = sample_challenge(&env, 0x99);
    let preview = client.preview_authorize(&agent, &merchant, &12_345_678, &0, &challenge);
    // Preview must NOT mutate state
    assert_eq!(client.get_policy(&agent).expected_nonce, 0);
    assert_eq!(client.get_policy(&agent).window_spent_stroops, 0);

    let real = client.authorize_payment(&agent, &merchant, &12_345_678, &0, &challenge);
    assert_eq!(preview, real);
}

#[test]
fn test_14_re_init_preserves_monotonic_nonce_and_updates_allowlist() {
    let env = setup_env(1_000);
    let contract_id = env.register(StellarGatePolicyGuard, ());
    let client = StellarGatePolicyGuardClient::new(&env, &contract_id);

    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let m1 = Address::generate(&env);
    let m2 = Address::generate(&env);

    client.init_policy(
        &owner,
        &agent,
        &10_000_000,
        &30_000_000,
        &100,
        &5_000,
        &vec![&env, m1.clone()],
    );
    client.authorize_payment(&agent, &m1, &5_000_000, &0, &sample_challenge(&env, 0xA1));

    // Owner rotates allowlist to m2
    client.update_allowlist(&owner, &agent, &vec![&env, m2.clone()]);
    assert_eq!(
        client.try_authorize_payment(&agent, &m1, &1_000_000, &1, &sample_challenge(&env, 0xA2)),
        Err(Ok(PolicyError::RecipientNotAllowed))
    );

    // Owner re-initializes session after revocation; expected_nonce stays 1 (cannot replay nonce 0!)
    client.revoke_session(&owner, &agent);
    let renewed = client.init_policy(
        &owner,
        &agent,
        &15_000_000,
        &45_000_000,
        &100,
        &6_000,
        &vec![&env, m2.clone()],
    );
    assert_eq!(renewed.expected_nonce, 1);
    assert!(!renewed.revoked);

    // Replay of nonce 0 must still fail!
    assert_eq!(
        client.try_authorize_payment(&agent, &m2, &5_000_000, &0, &sample_challenge(&env, 0xA1)),
        Err(Ok(PolicyError::InvalidNonce))
    );
    // Nonce 1 succeeds
    let ok = client.authorize_payment(&agent, &m2, &5_000_000, &1, &sample_challenge(&env, 0xA3));
    assert_eq!(ok.nonce, 1);
}

#[test]
fn test_15_explicit_auth_enforcement_without_mock() {
    // Do NOT call env.mock_all_auths() -> verifies owner.require_auth() and agent.require_auth() truly trap!
    let env = Env::default();
    env.ledger().with_mut(|li| li.sequence_number = 1_000);
    let contract_id = env.register(StellarGatePolicyGuard, ());
    let client = StellarGatePolicyGuardClient::new(&env, &contract_id);

    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);

    // Calling init_policy without owner authorization must fail host auth!
    let unauth = client.try_init_policy(
        &owner,
        &agent,
        &10_000_000,
        &50_000_000,
        &100,
        &5_000,
        &vec![&env, merchant],
    );
    assert!(unauth.is_err());
}

#[test]
fn test_16_cross_stack_golden_receipt_hash_vector() {
    // Golden vector verified identically in Soroban Rust, Node 24 TypeScript, and Browser JS!
    // domain = "STELLARGATE_X402V1" (18 bytes)
    // nonce = 0 (u64 BE)
    // amount = 5_000_000 (0.5 XLM, i128 BE)
    // ledger = 6_461_706 (u32 BE)
    // challenge = 32 bytes of 0x42
    let env = setup_env(6_461_706);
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
