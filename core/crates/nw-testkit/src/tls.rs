//! A TLS front for the test server.
//!
//! The test server speaks plain HTTP, which is all this client's tests need. Bitwarden's own
//! command-line client refuses to talk to anything but HTTPS, so to test against it the server
//! needs a TLS face. This provides one: it listens on a local port with a certificate made on
//! the spot, and relays whatever arrives to the test server.

use std::{
    fs,
    net::TcpListener,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
};

use rustls::pki_types::PrivateKeyDer;
use tokio_rustls::TlsAcceptor;

/// A running TLS front. It keeps relaying until the process ends.
pub struct TlsFront {
    url: String,
    certificate: PathBuf,
}

impl TlsFront {
    /// Starts a front for `server`, the test server's `http://host:port` address.
    pub fn start(server: &str) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let certified = rcgen::generate_simple_self_signed(vec![
            "127.0.0.1".to_owned(),
            "localhost".to_owned(),
        ])
        .expect("make a certificate");
        let certificate =
            std::env::temp_dir().join(format!("nw-testkit-{}.pem", uuid::Uuid::new_v4().simple()));
        fs::write(&certificate, certified.cert.pem()).expect("write the certificate");

        let key = PrivateKeyDer::Pkcs8(certified.signing_key.serialize_der().into());
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certified.cert.der().clone()], key)
            .expect("a TLS configuration");
        let acceptor = TlsAcceptor::from(Arc::new(config));

        let listener = TcpListener::bind("127.0.0.1:0").expect("a free local port");
        let port = listener.local_addr().expect("the port").port();
        listener
            .set_nonblocking(true)
            .expect("a non-blocking listener");
        let upstream = server
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .to_owned();

        // The relay gets a thread and a runtime of its own. Tests run commands that block, and
        // a relay sharing their runtime would be starved exactly when it is needed.
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a runtime for the relay");
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).expect("a listener");
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        continue;
                    };
                    let acceptor = acceptor.clone();
                    let upstream = upstream.clone();
                    tokio::spawn(async move {
                        let Ok(mut secure) = acceptor.accept(stream).await else {
                            return;
                        };
                        let Ok(mut plain) = tokio::net::TcpStream::connect(&upstream).await else {
                            return;
                        };
                        let _ = tokio::io::copy_bidirectional(&mut secure, &mut plain).await;
                    });
                }
            });
        });

        Self {
            url: format!("https://127.0.0.1:{port}"),
            certificate,
        }
    }

    /// The `https://` address to give to a client.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The certificate a client has to be told to trust, as a PEM file.
    pub fn certificate(&self) -> &Path {
        &self.certificate
    }
}

impl Drop for TlsFront {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.certificate);
    }
}
