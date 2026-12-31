#![no_std]

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, token, Address, Bytes,
    BytesN, Env, Vec,
};

/// Maximum number of allowlisted recipient addresses per delegated session (bounded to prevent DoS).
pub const MAX_ALLOWED_RECIPIENTS: u32 = 32;

/// Persistent & instance storage TTL settings (~30 days at ~5s/ledger).
const STORAGE_BUMP_THRESHOLD: u32 = 17_280;
const STORAGE_BUMP_EXTEND_TO: u32 = 518_400;

/// Canonical domain separator shared verbatim with the TypeScript x402 proxy and browser workbench.
const RECEIPT_DOMAIN_TAG: &[u8; 18] = b"STELLARGATE_X402V1";

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum PolicyError {
    /// Policy parameters are invalid (e.g., non-positive caps, window_cap < per_tx_cap, empty allowlist,
    /// zero burst config, or attempting to change the immutable vault token on re-init).
    InvalidPolicyConfig = 1,
    /// Caller attempted to mutate a session belonging to another owner.
    UnauthorizedOwner = 2,
    /// No active or historical delegated session (or settled receipt) found for the specified key.
    SessionNotFound = 3,
    /// Delegated session has been permanently revoked by its owner.
    SessionRevoked = 4,
    /// Delegated session is temporarily paused by its owner.
    SessionPaused = 5,
    /// Current ledger sequence has passed `expires_at_ledger`.
    SessionExpired = 6,
    /// Requested payment, deposit, or withdrawal amount must be strictly positive (> 0 stroops).
    InvalidAmount = 7,
    /// Replay protection: provided nonce does not match `expected_nonce`.
    InvalidNonce = 8,
    /// Target recipient is not present in the owner-approved allowlist.
    RecipientNotAllowed = 9,
    /// Payment amount exceeds `per_tx_cap_stroops`.
    ExceedsPerTxCap = 10,
    /// Cumulative spend in the current ledger window would exceed `window_cap_stroops`.
    ExceedsWindowCap = 11,
    /// Checked integer arithmetic overflow or underflow detected.
    ArithmeticOverflow = 12,
    /// Owner and delegated agent addresses must be distinct.
    OwnerCannotBeAgent = 13,
    /// Allowlist exceeds `MAX_ALLOWED_RECIPIENTS` (32).
    AllowlistTooLarge = 14,
    /// Vault does not hold enough custodied SEP-41 token balance to settle the payment or withdrawal.
    InsufficientVaultBalance = 15,
    /// Exactly-once anti-double-pay lock: this x402 challenge hash was already settled on-chain.
    ChallengeAlreadySettled = 16,
    /// On-chain burst velocity limit exceeded (`burst_tx_count >= max_burst_txs` inside `burst_window_secs`).
    BurstRateLimitExceeded = 17,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    Session(Address),
    SettledChallenge(Address, BytesN<32>),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyState {
    pub owner: Address,
    pub agent: Address,
    pub token: Address,
    pub vault_balance_stroops: i128,
    pub per_tx_cap_stroops: i128,
    pub window_cap_stroops: i128,
    pub window_ledgers: u32,
    pub window_start_ledger: u32,
    pub window_spent_stroops: i128,
    pub total_spent_stroops: i128,
    pub expires_at_ledger: u32,
    pub expected_nonce: u64,
    pub tx_count: u64,
    pub burst_window_secs: u64,
    pub max_burst_txs: u32,
    pub burst_window_start_ts: u64,
    pub burst_tx_count: u32,
    pub paused: bool,
    pub revoked: bool,
    pub allowed_recipients: Vec<Address>,
    pub last_receipt_hash: BytesN<32>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizationReceipt {
    pub agent: Address,
    pub recipient: Address,
    pub token: Address,
    pub amount_stroops: i128,
    pub nonce: u64,
    pub ledger: u32,
    pub remaining_window_stroops: i128,
    pub vault_balance_after_stroops: i128,
    pub receipt_hash: BytesN<32>,
}

#[contractevent(topics = ["sg_init"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyInitializedEvent {
    #[topic]
    pub owner: Address,
    #[topic]
    pub agent: Address,
    pub token: Address,
    pub per_tx_cap_stroops: i128,
    pub window_cap_stroops: i128,
    pub window_ledgers: u32,
    pub expires_at_ledger: u32,
    pub burst_window_secs: u64,
    pub max_burst_txs: u32,
}

#[contractevent(topics = ["sg_dep"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultDepositedEvent {
    #[topic]
    pub owner: Address,
    #[topic]
    pub agent: Address,
    pub token: Address,
    pub amount_stroops: i128,
    pub vault_balance_after: i128,
}

#[contractevent(topics = ["sg_wdrw"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultWithdrawnEvent {
    #[topic]
    pub owner: Address,
    #[topic]
    pub agent: Address,
    pub token: Address,
    pub amount_stroops: i128,
    pub vault_balance_after: i128,
}

#[contractevent(topics = ["sg_auth"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PaymentAuthorizedEvent {
    #[topic]
    pub agent: Address,
    #[topic]
    pub recipient: Address,
    pub token: Address,
    pub amount_stroops: i128,
    pub nonce: u64,
    pub remaining_window_stroops: i128,
    pub vault_balance_after: i128,
    pub receipt_hash: BytesN<32>,
}

#[contractevent(topics = ["sg_pause"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyPauseChangedEvent {
    #[topic]
    pub owner: Address,
    #[topic]
    pub agent: Address,
    pub paused: bool,
}

#[contractevent(topics = ["sg_revok"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyRevokedEvent {
    #[topic]
    pub owner: Address,
    #[topic]
    pub agent: Address,
    pub ledger: u32,
}

#[contract]
pub struct StellarGatePolicyGuard;

#[contractimpl]
impl StellarGatePolicyGuard {
    /// Initializes or updates a delegated AI agent SEP-41 SAC vault policy.
    ///
    /// Security invariants:
    /// - `owner.require_auth()` is mandatory.
    /// - Binds an immutable SEP-41 `token` (e.g., Native XLM SAC or USDC SAC) per agent session;
    ///   re-initializing with a different token is rejected with `InvalidPolicyConfig` to prevent
    ///   cross-token vault accounting corruption.
    /// - Preserves `vault_balance_stroops`, `expected_nonce`, `total_spent_stroops`, `tx_count`,
    ///   and `last_receipt_hash` across owner re-config so custodied funds can never be stranded
    ///   and historical nonces can never be replayed.
    /// - All caps and burst guard parameters are strictly positive, `window_cap >= per_tx_cap`,
    ///   and `allowed_recipients` is non-empty and bounded by `MAX_ALLOWED_RECIPIENTS` (32).
    #[allow(clippy::too_many_arguments)]
    pub fn init_policy(
        env: Env,
        owner: Address,
        agent: Address,
        token: Address,
        per_tx_cap_stroops: i128,
        window_cap_stroops: i128,
        window_ledgers: u32,
        expires_at_ledger: u32,
        allowed_recipients: Vec<Address>,
        burst_window_secs: u64,
        max_burst_txs: u32,
    ) -> Result<PolicyState, PolicyError> {
        owner.require_auth();

        if owner == agent {
            return Err(PolicyError::OwnerCannotBeAgent);
        }

        let current_ledger = env.ledger().sequence();
        if per_tx_cap_stroops <= 0
            || window_cap_stroops <= 0
            || window_cap_stroops < per_tx_cap_stroops
            || window_ledgers == 0
            || expires_at_ledger <= current_ledger
            || allowed_recipients.is_empty()
            || burst_window_secs == 0
            || max_burst_txs == 0
        {
            return Err(PolicyError::InvalidPolicyConfig);
        }

        if allowed_recipients.len() > MAX_ALLOWED_RECIPIENTS {
            return Err(PolicyError::AllowlistTooLarge);
        }

        let key = DataKey::Session(agent.clone());
        let (vault_balance_stroops, expected_nonce, total_spent_stroops, tx_count, last_receipt_hash) =
            if let Some(existing) = env.storage().persistent().get::<DataKey, PolicyState>(&key) {
                if existing.owner != owner {
                    return Err(PolicyError::UnauthorizedOwner);
                }
                if existing.token != token {
                    return Err(PolicyError::InvalidPolicyConfig);
                }
                // Preserve custodied balance, monotonic nonce & historical totals across re-delegation.
                (
                    existing.vault_balance_stroops,
                    existing.expected_nonce,
                    existing.total_spent_stroops,
                    existing.tx_count,
                    existing.last_receipt_hash,
                )
            } else {
                (0i128, 0u64, 0i128, 0u64, BytesN::from_array(&env, &[0u8; 32]))
            };

        let state = PolicyState {
            owner: owner.clone(),
            agent: agent.clone(),
            token: token.clone(),
            vault_balance_stroops,
            per_tx_cap_stroops,
            window_cap_stroops,
            window_ledgers,
            window_start_ledger: current_ledger,
            window_spent_stroops: 0,
            total_spent_stroops,
            expires_at_ledger,
            expected_nonce,
            tx_count,
            burst_window_secs,
            max_burst_txs,
            burst_window_start_ts: env.ledger().timestamp(),
            burst_tx_count: 0,
            paused: false,
            revoked: false,
            allowed_recipients,
            last_receipt_hash,
        };

        env.storage().persistent().set(&key, &state);
        bump_persistent(&env, &key);
        bump_instance(&env);

        PolicyInitializedEvent {
            owner,
            agent,
            token,
            per_tx_cap_stroops,
            window_cap_stroops,
            window_ledgers,
            expires_at_ledger,
            burst_window_secs,
            max_burst_txs,
        }
        .publish(&env);

        Ok(state)
    }

    /// Deposits SEP-41 tokens (XLM SAC or USDC/EURC SAC) from `owner` into the contract's
    /// segregated vault balance for `agent`. Checks-Effects-Interactions enforced.
    pub fn deposit(
        env: Env,
        owner: Address,
        agent: Address,
        amount_stroops: i128,
    ) -> Result<i128, PolicyError> {
        owner.require_auth();

        if amount_stroops <= 0 {
            return Err(PolicyError::InvalidAmount);
        }

        let key = DataKey::Session(agent.clone());
        let mut session = env
            .storage()
            .persistent()
            .get::<DataKey, PolicyState>(&key)
            .ok_or(PolicyError::SessionNotFound)?;

        if session.owner != owner {
            return Err(PolicyError::UnauthorizedOwner);
        }

        let new_balance = session
            .vault_balance_stroops
            .checked_add(amount_stroops)
            .ok_or(PolicyError::ArithmeticOverflow)?;
        let token_addr = session.token.clone();

        // Effects before external token transfer interaction
        session.vault_balance_stroops = new_balance;
        env.storage().persistent().set(&key, &session);
        bump_persistent(&env, &key);
        bump_instance(&env);

        let token_client = token::Client::new(&env, &token_addr);
        token_client.transfer(&owner, &env.current_contract_address(), &amount_stroops);

        VaultDepositedEvent {
            owner,
            agent,
            token: token_addr,
            amount_stroops,
            vault_balance_after: new_balance,
        }
        .publish(&env);

        Ok(new_balance)
    }

    /// Withdraws custodied SEP-41 tokens back to `owner`.
    /// Intentionally permitted even when `revoked == true` or `paused == true` so the owner can
    /// ALWAYS recover 100% of remaining vault funds immediately after revoking a rogue agent.
    pub fn withdraw_owner(
        env: Env,
        owner: Address,
        agent: Address,
        amount_stroops: i128,
    ) -> Result<i128, PolicyError> {
        owner.require_auth();

        if amount_stroops <= 0 {
            return Err(PolicyError::InvalidAmount);
        }

        let key = DataKey::Session(agent.clone());
        let mut session = env
            .storage()
            .persistent()
            .get::<DataKey, PolicyState>(&key)
            .ok_or(PolicyError::SessionNotFound)?;

        if session.owner != owner {
            return Err(PolicyError::UnauthorizedOwner);
        }
        if amount_stroops > session.vault_balance_stroops {
            return Err(PolicyError::InsufficientVaultBalance);
        }

        let new_balance = session
            .vault_balance_stroops
            .checked_sub(amount_stroops)
            .ok_or(PolicyError::ArithmeticOverflow)?;
        let token_addr = session.token.clone();

        // Effects before external token transfer interaction
        session.vault_balance_stroops = new_balance;
        env.storage().persistent().set(&key, &session);
        bump_persistent(&env, &key);
        bump_instance(&env);

        let token_client = token::Client::new(&env, &token_addr);
        token_client.transfer(&env.current_contract_address(), &owner, &amount_stroops);

        VaultWithdrawnEvent {
            owner,
            agent,
            token: token_addr,
            amount_stroops,
            vault_balance_after: new_balance,
        }
        .publish(&env);

        Ok(new_balance)
    }

    /// Authorizes AND atomically settles an x402 payment from the contract's SEP-41 vault to `recipient`.
    ///
    /// Security invariants:
    /// - `agent.require_auth()` is mandatory; `agent` itself holds zero treasury custody.
    /// - Enforces `!revoked (#4)`, `!paused (#5)`, expiry (`#6`), positive amount (`#7`),
    ///   monotonic nonce (`#8`), allowlist (`#9`), per-tx cap (`#10`), rolling window cap (`#11`),
    ///   exactly-once settled challenge lock (`#16`), burst velocity limit (`#17`), and
    ///   vault solvency (`#15`).
    /// - Applies all state mutations and persists `SettledChallenge` BEFORE transferring SEP-41
    ///   tokens from `current_contract_address()` -> `recipient` (Checks-Effects-Interactions).
    pub fn authorize_payment(
        env: Env,
        agent: Address,
        recipient: Address,
        amount_stroops: i128,
        nonce: u64,
        x402_challenge_hash: BytesN<32>,
    ) -> Result<AuthorizationReceipt, PolicyError> {
        agent.require_auth();

        let key = DataKey::Session(agent.clone());
        let mut session = env
            .storage()
            .persistent()
            .get::<DataKey, PolicyState>(&key)
            .ok_or(PolicyError::SessionNotFound)?;

        let receipt = evaluate_and_apply(
            &env,
            &mut session,
            &recipient,
            amount_stroops,
            nonce,
            &x402_challenge_hash,
        )?;

        let token_addr = session.token.clone();
        let challenge_key = DataKey::SettledChallenge(agent.clone(), x402_challenge_hash);

        // Effects before external token transfer interaction
        env.storage().persistent().set(&key, &session);
        bump_persistent(&env, &key);
        env.storage().persistent().set(&challenge_key, &receipt);
        bump_persistent(&env, &challenge_key);
        bump_instance(&env);

        // Atomic SEP-41 SAC payout from contract vault directly to allowlisted merchant
        let token_client = token::Client::new(&env, &token_addr);
        token_client.transfer(&env.current_contract_address(), &recipient, &amount_stroops);

        PaymentAuthorizedEvent {
            agent,
            recipient,
            token: token_addr,
            amount_stroops,
            nonce,
            remaining_window_stroops: receipt.remaining_window_stroops,
            vault_balance_after: receipt.vault_balance_after_stroops,
            receipt_hash: receipt.receipt_hash.clone(),
        }
        .publish(&env);

        Ok(receipt)
    }

    /// Read-only pre-flight simulation matching `authorize_payment` 1:1 (including `#15`, `#16`, `#17`)
    /// without mutating storage or executing token transfers.
    pub fn preview_authorize(
        env: Env,
        agent: Address,
        recipient: Address,
        amount_stroops: i128,
        nonce: u64,
        x402_challenge_hash: BytesN<32>,
    ) -> Result<AuthorizationReceipt, PolicyError> {
        let key = DataKey::Session(agent);
        let mut session = env
            .storage()
            .persistent()
            .get::<DataKey, PolicyState>(&key)
            .ok_or(PolicyError::SessionNotFound)?;

        evaluate_and_apply(
            &env,
            &mut session,
            &recipient,
            amount_stroops,
            nonce,
            &x402_challenge_hash,
        )
    }

    /// Temporarily pauses or resumes an active delegated session. Owner-only.
    pub fn set_paused(
        env: Env,
        owner: Address,
        agent: Address,
        paused: bool,
    ) -> Result<PolicyState, PolicyError> {
        owner.require_auth();

        let key = DataKey::Session(agent.clone());
        let mut session = env
            .storage()
            .persistent()
            .get::<DataKey, PolicyState>(&key)
            .ok_or(PolicyError::SessionNotFound)?;

        if session.owner != owner {
            return Err(PolicyError::UnauthorizedOwner);
        }
        if session.revoked {
            return Err(PolicyError::SessionRevoked);
        }

        session.paused = paused;
        env.storage().persistent().set(&key, &session);
        bump_persistent(&env, &key);
        bump_instance(&env);

        PolicyPauseChangedEvent {
            owner,
            agent,
            paused,
        }
        .publish(&env);

        Ok(session)
    }

    /// Updates the allowed recipient list for an active session. Owner-only.
    pub fn update_allowlist(
        env: Env,
        owner: Address,
        agent: Address,
        allowed_recipients: Vec<Address>,
    ) -> Result<PolicyState, PolicyError> {
        owner.require_auth();

        if allowed_recipients.is_empty() {
            return Err(PolicyError::InvalidPolicyConfig);
        }
        if allowed_recipients.len() > MAX_ALLOWED_RECIPIENTS {
            return Err(PolicyError::AllowlistTooLarge);
        }

        let key = DataKey::Session(agent);
        let mut session = env
            .storage()
            .persistent()
            .get::<DataKey, PolicyState>(&key)
            .ok_or(PolicyError::SessionNotFound)?;

        if session.owner != owner {
            return Err(PolicyError::UnauthorizedOwner);
        }
        if session.revoked {
            return Err(PolicyError::SessionRevoked);
        }

        session.allowed_recipients = allowed_recipients;
        env.storage().persistent().set(&key, &session);
        bump_persistent(&env, &key);
        bump_instance(&env);

        Ok(session)
    }

    /// Emergency kill-switch: immediately revokes and pauses the agent session. Owner-only.
    /// Custodied funds remain safe in the vault and can be 100% recovered via `withdraw_owner`.
    pub fn revoke_session(
        env: Env,
        owner: Address,
        agent: Address,
    ) -> Result<PolicyState, PolicyError> {
        owner.require_auth();

        let key = DataKey::Session(agent.clone());
        let mut session = env
            .storage()
            .persistent()
            .get::<DataKey, PolicyState>(&key)
            .ok_or(PolicyError::SessionNotFound)?;

        if session.owner != owner {
            return Err(PolicyError::UnauthorizedOwner);
        }

        session.revoked = true;
        session.paused = true;
        env.storage().persistent().set(&key, &session);
        bump_persistent(&env, &key);
        bump_instance(&env);

        PolicyRevokedEvent {
            owner,
            agent,
            ledger: env.ledger().sequence(),
        }
        .publish(&env);

        Ok(session)
    }

    /// Returns the stored policy and vault custody state for an agent.
    pub fn get_policy(env: Env, agent: Address) -> Result<PolicyState, PolicyError> {
        let key = DataKey::Session(agent);
        env.storage()
            .persistent()
            .get::<DataKey, PolicyState>(&key)
            .ok_or(PolicyError::SessionNotFound)
    }

    /// Returns the currently custodied SEP-41 vault balance (in stroops) for an agent session.
    pub fn get_vault_balance(env: Env, agent: Address) -> Result<i128, PolicyError> {
        let key = DataKey::Session(agent);
        let session = env
            .storage()
            .persistent()
            .get::<DataKey, PolicyState>(&key)
            .ok_or(PolicyError::SessionNotFound)?;
        Ok(session.vault_balance_stroops)
    }

    /// Read-only on-chain finality lookup for merchants and retry-recovery clients:
    /// returns the canonical `AuthorizationReceipt` if `x402_challenge_hash` was settled on-chain.
    pub fn get_settlement_receipt(
        env: Env,
        agent: Address,
        x402_challenge_hash: BytesN<32>,
    ) -> Result<AuthorizationReceipt, PolicyError> {
        let key = DataKey::SettledChallenge(agent, x402_challenge_hash);
        env.storage()
            .persistent()
            .get::<DataKey, AuthorizationReceipt>(&key)
            .ok_or(PolicyError::SessionNotFound)
    }

    /// Pure deterministic receipt hash helper exposed for cross-stack parity verification
    /// across Soroban Rust, Node 24 TypeScript proxy, and the live Testnet browser workbench.
    pub fn compute_receipt_hash(
        env: Env,
        nonce: u64,
        amount_stroops: i128,
        ledger: u32,
        x402_challenge_hash: BytesN<32>,
    ) -> BytesN<32> {
        compute_canonical_receipt_hash(&env, nonce, amount_stroops, ledger, &x402_challenge_hash)
    }
}

fn bump_persistent(env: &Env, key: &DataKey) {
    env.storage()
        .persistent()
        .extend_ttl(key, STORAGE_BUMP_THRESHOLD, STORAGE_BUMP_EXTEND_TO);
}

fn bump_instance(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(STORAGE_BUMP_THRESHOLD, STORAGE_BUMP_EXTEND_TO);
}

fn evaluate_and_apply(
    env: &Env,
    session: &mut PolicyState,
    recipient: &Address,
    amount_stroops: i128,
    nonce: u64,
    x402_challenge_hash: &BytesN<32>,
) -> Result<AuthorizationReceipt, PolicyError> {
    if session.revoked {
        return Err(PolicyError::SessionRevoked);
    }
    if session.paused {
        return Err(PolicyError::SessionPaused);
    }

    let current_ledger = env.ledger().sequence();
    if current_ledger > session.expires_at_ledger {
        return Err(PolicyError::SessionExpired);
    }

    if amount_stroops <= 0 {
        return Err(PolicyError::InvalidAmount);
    }

    if nonce != session.expected_nonce {
        return Err(PolicyError::InvalidNonce);
    }

    if !is_recipient_allowed(&session.allowed_recipients, recipient) {
        return Err(PolicyError::RecipientNotAllowed);
    }

    if amount_stroops > session.per_tx_cap_stroops {
        return Err(PolicyError::ExceedsPerTxCap);
    }

    // Advance ledger spending window by exact window multiples to prevent boundary-drift abuse.
    let elapsed = current_ledger.saturating_sub(session.window_start_ledger);
    if elapsed >= session.window_ledgers {
        let windows_passed = elapsed / session.window_ledgers;
        let advance = windows_passed
            .checked_mul(session.window_ledgers)
            .ok_or(PolicyError::ArithmeticOverflow)?;
        session.window_start_ledger = session
            .window_start_ledger
            .checked_add(advance)
            .ok_or(PolicyError::ArithmeticOverflow)?;
        session.window_spent_stroops = 0;
    }

    let new_window_spent = session
        .window_spent_stroops
        .checked_add(amount_stroops)
        .ok_or(PolicyError::ArithmeticOverflow)?;
    if new_window_spent > session.window_cap_stroops {
        return Err(PolicyError::ExceedsWindowCap);
    }

    // On-chain exactly-once anti-double-pay challenge lock (#16)
    let challenge_key =
        DataKey::SettledChallenge(session.agent.clone(), x402_challenge_hash.clone());
    if env.storage().persistent().has(&challenge_key) {
        return Err(PolicyError::ChallengeAlreadySettled);
    }

    // On-chain burst velocity guard (#17) using ledger timestamp
    let now_ts = env.ledger().timestamp();
    let mut burst_start = session.burst_window_start_ts;
    let mut burst_count = session.burst_tx_count;
    if now_ts >= burst_start.saturating_add(session.burst_window_secs) {
        burst_start = now_ts;
        burst_count = 0;
    }
    if burst_count >= session.max_burst_txs {
        return Err(PolicyError::BurstRateLimitExceeded);
    }
    let next_burst_count = burst_count
        .checked_add(1)
        .ok_or(PolicyError::ArithmeticOverflow)?;

    // Vault custody solvency check (#15)
    if amount_stroops > session.vault_balance_stroops {
        return Err(PolicyError::InsufficientVaultBalance);
    }
    let vault_balance_after_stroops = session
        .vault_balance_stroops
        .checked_sub(amount_stroops)
        .ok_or(PolicyError::ArithmeticOverflow)?;

    let remaining_window_stroops = session
        .window_cap_stroops
        .checked_sub(new_window_spent)
        .ok_or(PolicyError::ArithmeticOverflow)?;

    let new_total_spent = session
        .total_spent_stroops
        .checked_add(amount_stroops)
        .ok_or(PolicyError::ArithmeticOverflow)?;
    let next_nonce = session
        .expected_nonce
        .checked_add(1)
        .ok_or(PolicyError::ArithmeticOverflow)?;
    let next_tx_count = session
        .tx_count
        .checked_add(1)
        .ok_or(PolicyError::ArithmeticOverflow)?;

    let receipt_hash = compute_canonical_receipt_hash(
        env,
        nonce,
        amount_stroops,
        current_ledger,
        x402_challenge_hash,
    );

    session.vault_balance_stroops = vault_balance_after_stroops;
    session.window_spent_stroops = new_window_spent;
    session.total_spent_stroops = new_total_spent;
    session.expected_nonce = next_nonce;
    session.tx_count = next_tx_count;
    session.burst_window_start_ts = burst_start;
    session.burst_tx_count = next_burst_count;
    session.last_receipt_hash = receipt_hash.clone();

    Ok(AuthorizationReceipt {
        agent: session.agent.clone(),
        recipient: recipient.clone(),
        token: session.token.clone(),
        amount_stroops,
        nonce,
        ledger: current_ledger,
        remaining_window_stroops,
        vault_balance_after_stroops,
        receipt_hash,
    })
}

fn is_recipient_allowed(allowlist: &Vec<Address>, target: &Address) -> bool {
    for addr in allowlist.iter() {
        if &addr == target {
            return true;
        }
    }
    false
}

/// Computes SHA-256("STELLARGATE_X402V1" || nonce_u64_be || amount_i128_be || ledger_u32_be || challenge_hash_32).
/// Total fixed preimage length = 18 + 8 + 16 + 4 + 32 = 78 bytes.
fn compute_canonical_receipt_hash(
    env: &Env,
    nonce: u64,
    amount_stroops: i128,
    ledger: u32,
    x402_challenge_hash: &BytesN<32>,
) -> BytesN<32> {
    let mut raw = [0u8; 78];
    raw[0..18].copy_from_slice(RECEIPT_DOMAIN_TAG);
    raw[18..26].copy_from_slice(&nonce.to_be_bytes());
    raw[26..42].copy_from_slice(&amount_stroops.to_be_bytes());
    raw[42..46].copy_from_slice(&ledger.to_be_bytes());
    raw[46..78].copy_from_slice(&x402_challenge_hash.to_array());

    let bytes = Bytes::from_slice(env, &raw);
    env.crypto().sha256(&bytes).into()
}

#[cfg(test)]
mod test;
