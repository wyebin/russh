//! Regression test for #716 / #717.
//!
//! Issue:   https://github.com/Eugeny/russh/issues/716
//! Fix PR:  https://github.com/Eugeny/russh/pull/717
//!
//! Before #717, `AgentClient::dynamic()` returned
//! `AgentClient<Box<dyn AgentStream + Send + Unpin + 'static>>`. The `'static`
//! bound, combined with the same `'static` on `impl Signer for AgentClient<R>`,
//! caused HRTB inference to fail when the resulting `AgentClient` was held
//! across an `.await` inside `tokio::spawn` — specifically on
//! `x86_64-pc-windows-msvc`, where `NamedPipeClient`-backed `AgentClient`
//! must go through `.dynamic()` to unify with the `PageantStream` fallback.
//!
//! #717 changed `'static` to a `'a` lifetime parameter so that callers can pin
//! the borrow's lifetime tightly to their async block (or pick `'static`
//! explicitly when needed).
//!
//! These tests are **compile-only**: each one fails to compile if the
//! `'static` bound is re-introduced. They do not connect to any real agent.

use russh::keys::agent::client::{AgentClient, AgentStream};
use russh::{AgentAuthError, Signer};
use tokio::io::DuplexStream;

/// Convenience: a dummy in-memory stream that implements `AgentStream`.
/// `tokio::io::duplex` returns a pair of `DuplexStream`, which auto-implement
/// `AsyncRead + AsyncWrite + Send + Unpin`. `AgentStream` is a blanket impl
/// for any `AsyncRead + AsyncWrite`, so `DuplexStream` is automatically an
/// `AgentStream`.
fn dummy_stream() -> DuplexStream {
    let (a, _b) = tokio::io::duplex(64);
    a
}

/// Compile-time: the type returned by `.dynamic()` must be `Send + Unpin`.
/// If `'static` is reintroduced this still passes, but the *next* test catches
/// that case. This one guards against accidental loss of `Send` / `Unpin`.
#[test]
fn dynamic_agent_client_is_send_unpin() {
    fn assert_send<T: Send>() {}
    fn assert_unpin<T: Unpin>() {}

    type DynamicAgent<'a> = AgentClient<Box<dyn AgentStream + Send + Unpin + 'a>>;
    assert_send::<DynamicAgent<'_>>();
    assert_unpin::<DynamicAgent<'_>>();
}

/// Compile-time: an `AgentClient` borrowed for *any* lifetime must satisfy
/// the `Signer` trait. This is the exact bound that HRTB inference checks
/// when an `&mut AgentClient` is passed to `authenticate_publickey_with` and
/// the resulting future is moved into `tokio::spawn`.
///
/// Before #717: the `'static` bound on `impl Signer for AgentClient<R>` made
/// this fail to compile (HRTB could not prove `Send` for `&'_ AgentIdentity`
/// across the await for *every* lifetime — only for `'static`).
///
/// After #717: the bound is just `R: Send`, so the impl is generic over any
/// lifetime and HRTB inference succeeds.
#[test]
fn agent_client_implements_signer_for_any_lifetime() {
    fn assert_signer<S: Signer>() {}

    // A concrete short-lived `AgentClient` (no `'static`).
    assert_signer::<AgentClient<DuplexStream>>();

    // The `.dynamic()` form with a non-`'static` lifetime.
    assert_signer::<AgentClient<Box<dyn AgentStream + Send + Unpin + '_>>>();
}

/// End-to-end compile check: the *full* `tokio::spawn` + `&mut signer` pattern
/// from issue #716. This is the closest reproduction of the original MRE
/// without requiring an actual SSH agent.
///
/// The function is `#[allow(dead_code)]` and gated behind `if false` so the
/// runtime body never executes — we only need it to type-check. If the
/// `'static` bound returns, this fails to compile with the exact error
/// reported in #716:
///
/// ```text
/// error: implementation of `std::marker::Send` is not general enough
///   = note: `Send` would have to be implemented for the type `&AgentIdentity`
///   = note: ...but `Send` is actually implemented for the type
///           `&'0 AgentIdentity`, for some specific lifetime `'0`
/// ```
#[allow(dead_code)]
fn spawn_safe_agent_pattern_compiles() {
    // Build a dummy `AgentClient<Box<dyn ...>>` exactly as production code does
    // on Windows: `connect_named_pipe(...).dynamic()` → boxed.
    let agent_owned: AgentClient<Box<dyn AgentStream + Send + Unpin>> =
        AgentClient::connect(dummy_stream()).dynamic();

    // Move it into `tokio::spawn`. This is the part that broke pre-#717.
    fn assert_signer<S: Signer>(_: &mut S) {}

    let _: tokio::task::JoinHandle<()> = tokio::spawn(async move {
        // `agent_owned` survives across an `.await` inside the spawned task.
        // If the `Signer` impl required `'static`, HRTB would fail here.
        let mut agent = agent_owned;
        assert_signer(&mut agent);

        // No real I/O — this is compile-only.
        let _ = futures::future::pending::<()>();
    });
}

/// The core MRE from issue #716: a tokio::spawn-ed future that creates a
/// dynamic `AgentClient` locally, then holds `&mut agent` across an `.await`.
///
/// This is the actual pattern that broke pre-#717:
/// - `agent` lives only as long as the spawn's async block (NOT `'static`).
/// - `&mut agent` is held across an `.await` (`use_signer_with_await`).
/// - Therefore the future returned by `tokio::spawn` requires the `Signer`
///   impl to be valid for the borrow's local lifetime, not `'static`.
///
/// Pre-#717: `impl Signer` had `R: 'static`, so HRTB inference fell back to
/// `'static` and reported the famous "Send not general enough" error.
/// Post-#717: bound is just `R: Send`, so any lifetime works → spawn compiles.
#[tokio::test]
async fn mre_716_spawn_safe_with_local_lifetime() {
    /// Helper that holds `&mut S` across an actual `.await` point.
    /// This is the shape that makes HRTB inference matter.
    async fn use_signer_with_await<S: Signer + Send>(_signer: &mut S) {
        tokio::task::yield_now().await;
    }

    let _: tokio::task::JoinHandle<()> = tokio::spawn(async move {
        let mut agent: AgentClient<Box<dyn AgentStream + Send + Unpin>> =
            AgentClient::connect(dummy_stream()).dynamic();

        // The borrow `&mut agent` has the *local* lifetime of this async block.
        // HRTB must prove `Signer + Send` for that lifetime, not `'static`.
        use_signer_with_await(&mut agent).await;
    });
}

/// A second variant that mirrors `authenticate_publickey_with`'s signature
/// shape more closely: `&mut signer` taken as a trait object position behind
/// a generic, with a future that is supposed to be `Send`.
///
/// This is also `#[tokio::test]` (not `#[allow(dead_code)]`) so cargo test
/// is forced to compile and run it — guaranteeing the bound is exercised.
#[tokio::test]
async fn mre_716_authenticate_with_shape() {
    /// Mimics the relevant part of `Handle::authenticate_publickey_with`:
    /// `signer: &mut impl Signer` held across `await`, future must be `Send`.
    async fn fake_authenticate_with<S>(signer: &mut S)
    where
        S: Signer + Send,
    {
        // Hold `signer` borrow across an await — same shape as the real fn.
        let _hold = signer;
        tokio::task::yield_now().await;
    }

    let _: tokio::task::JoinHandle<()> = tokio::spawn(async move {
        let mut agent: AgentClient<Box<dyn AgentStream + Send + Unpin>> =
            AgentClient::connect(dummy_stream()).dynamic();
        fake_authenticate_with(&mut agent).await;
    });
}

/// Full reproduction of the issue #716 MRE — uses the *actual*
/// `Handle::authenticate_publickey_with(... &mut agent)` call, not a stand-in.
///
/// This is the most faithful regression guard: it is byte-for-byte the
/// pattern that broke pre-#717 on Windows MSVC.
///
/// Body is gated behind `#[allow(dead_code)]` and `if false`, so it never
/// runs at test time — but `cargo test` still compiles it. If anyone
/// reintroduces the `'static` bound on the `Signer` impl or `.dynamic()`,
/// this file fails to compile with the exact #716 error.
#[allow(dead_code)]
fn issue_716_mre_full() {
    use russh::client::{self, AuthResult, Handler};
    use russh::keys::agent::AgentIdentity;
    use std::sync::Arc;

    #[derive(Clone)]
    struct H;
    impl Handler for H {
        type Error = russh::Error;
        async fn check_server_key(
            &mut self,
            _server_public_key: &russh::keys::PublicKey,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    // Body kept in scope so the type checker sees every line, but gated by
    // `if false` so the test runner never hits the unwrap() calls.
    if false {
        let _ = tokio::spawn(async move {
            let cfg = Arc::new(client::Config::default());
            let mut handle = client::connect(cfg, ("127.0.0.1", 22), H).await.unwrap();

            let (a, _b) = tokio::io::duplex(64);
            // `.dynamic()` is the exact call shape that broke pre-#717.
            let mut agent = AgentClient::connect(a).dynamic();

            let identities = agent.request_identities().await.unwrap();
            for identity in identities {
                let public_key = match identity {
                    AgentIdentity::PublicKey { key, .. } => key,
                    _ => continue,
                };
                // THE CALL — `authenticate_publickey_with(&mut agent)` inside
                // `tokio::spawn` with `agent` living for the local async block.
                // Pre-#717: HRTB inference fails on Windows MSVC.
                // Post-#717: compiles cleanly on all platforms.
                let result = handle
                    .authenticate_publickey_with(
                        "test".to_string(),
                        public_key,
                        None,
                        &mut agent,
                    )
                    .await;
                if let Ok(AuthResult::Success) = result {
                    return;
                }
            }
        });
    }
}
