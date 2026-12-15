// SPDX-License-Identifier: MIT OR Apache-2.0
// Local addition (psshd #202; not part of upstream mwget; it links into mwget's license).
//
// reqwest 0.13's `rustls` feature pulls in aws-lc-rs (aws-lc-sys does not compile for the PS5)
// and verifies against the platform's certificate store (rustls-platform-verifier), which the
// console may not have. This module gives mwget the item's stated stack instead: rustls over
// `ring`, with Mozilla's root set (webpki-roots) compiled into the ELF. No file is read.

use std::sync::Arc;

/// Make `ring` the process-wide default crypto provider (reqwest's `rustls-no-provider` has
/// none of its own). Safe to call more than once. **Any program that builds a reqwest `Client`
/// from this crate must call it first** (the `--no-check-certificate` path has no provider of its
/// own and reqwest panics without a default); `client_config` below does not need it.
#[allow(deprecated)] // rustls: ring has no post-quantum groups; fine for a downloader
pub fn install_ring_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// A rustls client config that verifies server certificates against the compiled-in
/// webpki-roots and the host name, over `ring`, HTTP/1.1 only (mwget builds reqwest without
/// its `http2` feature).
#[allow(deprecated)]
pub fn client_config() -> rustls::ClientConfig {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("ring supports the default TLS versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}
