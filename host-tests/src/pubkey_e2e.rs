//! Host-side end-to-end of SSH public-key auth (ITEM-022).
//!
//! A real russh client signs with a freshly generated ed25519 key; a real
//! russh server on loopback verifies the signature and calls a handler
//! whose `auth_publickey` makes the same call psshd's does
//! (`authorized_keys::authorize` against keys loaded from a file). This
//! proves the key the client holds reaches the decision and is accepted,
//! and that an unlisted key and a wrong user are refused. psshd's own
//! handler lives in src/main.rs (PS5-only), so it is mirrored, not
//! included.

#![cfg(test)]

use std::sync::Arc;
use std::time::Duration;

use russh::client;
use russh::keys::{Algorithm, PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyBase64};
use russh::server::{self, Auth, VerifiedPublicKey};
use russh::MethodKind;

use crate::authorized_keys::{authorize, load_authorized_keys_from};

const USER: &str = "psshd-test";

struct Srv {
    keys: Arc<Vec<PublicKey>>,
}

impl server::Handler for Srv {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if authorize(USER, &self.keys, user, key.public_key) {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                proceed_with_methods: Some(russh::MethodSet::from(
                    &[MethodKind::Password, MethodKind::PublicKey][..],
                )),
                partial_success: false,
            })
        }
    }
}

struct Cli;

impl client::Handler for Cli {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

fn ed25519() -> PrivateKey {
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()
}

// One connection: start a server for one accept, connect, try `user` with
// `key`. Returns whether auth succeeded.
async fn try_auth(keys: Arc<Vec<PublicKey>>, user: &str, key: PrivateKey) -> bool {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_config = Arc::new(server::Config {
        keys: vec![ed25519()],
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        ..Default::default()
    });
    let srv = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        if let Ok(running) = server::run_stream(srv_config, sock, Srv { keys }).await {
            let _ = running.await;
        }
    });

    let mut handle = client::connect(Arc::new(client::Config::default()), addr, Cli)
        .await
        .unwrap();
    let res = handle
        .authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), None))
        .await
        .unwrap();
    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "", "en")
        .await;
    drop(handle);
    srv.abort();
    res.success()
}

#[tokio::test]
async fn publickey_over_loopback() {
    let client_key = ed25519();
    let line = format!(
        "{} {} client@host\n",
        client_key.public_key().algorithm().as_str(),
        client_key.public_key().public_key_base64()
    );
    let path = std::env::temp_dir().join(format!("psshd-ak-e2e-{}", std::process::id()));
    std::fs::write(&path, format!("# e2e\n{}", line)).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let keys = Arc::new(load_authorized_keys_from(&path).unwrap());
    let _ = std::fs::remove_file(&path);
    assert_eq!(keys.len(), 1);

    assert!(try_auth(keys.clone(), USER, client_key.clone()).await, "listed key, right user");
    assert!(!try_auth(keys.clone(), "someone", client_key).await, "listed key, wrong user");
    assert!(!try_auth(keys, USER, ed25519()).await, "unlisted key");
}

// ITEM-055: the banner lists only the methods the handler implements. A
// server built with psshd's `advertised_methods()` (as main.rs does) must
// not offer keyboard-interactive; russh's default config does, which is
// the bug.
async fn remaining_methods(methods: Option<russh::MethodSet>) -> Vec<MethodKind> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut cfg = server::Config {
        keys: vec![ed25519()],
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        ..Default::default()
    };
    if let Some(m) = methods {
        cfg.methods = m;
    }
    let srv_config = Arc::new(cfg);
    let srv = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let keys = Arc::new(Vec::new());
        if let Ok(running) = server::run_stream(srv_config, sock, Srv { keys }).await {
            let _ = running.await;
        }
    });
    let mut handle = client::connect(Arc::new(client::Config::default()), addr, Cli)
        .await
        .unwrap();
    let res = handle.authenticate_none(USER).await.unwrap();
    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "", "en")
        .await;
    drop(handle);
    srv.abort();
    match res {
        client::AuthResult::Failure { remaining_methods, .. } => {
            let set: Vec<MethodKind> = remaining_methods.iter().copied().collect();
            set
        }
        client::AuthResult::Success => panic!("none auth must not succeed"),
    }
}

#[tokio::test]
async fn banner_omits_keyboard_interactive() {
    let default = remaining_methods(None).await;
    assert!(
        default.contains(&MethodKind::KeyboardInteractive),
        "premise: russh default advertises keyboard-interactive, got {default:?}"
    );
    let ours = remaining_methods(Some(crate::authorized_keys::advertised_methods())).await;
    assert!(!ours.contains(&MethodKind::KeyboardInteractive), "got {ours:?}");
    assert!(ours.contains(&MethodKind::Password), "got {ours:?}");
    assert!(ours.contains(&MethodKind::PublicKey), "got {ours:?}");
}
