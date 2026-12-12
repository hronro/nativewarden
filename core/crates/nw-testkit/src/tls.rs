//! Local TLS reverse proxy for the plain-HTTP test server.
//!
//! Bitwarden's official `bw` CLI refuses plain HTTP URLs, so interoperability tests front the
//! local test server with this self-signed HTTPS proxy.

use std::{
    fs,
    net::TcpListener,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
};

use rustls::pki_types::PrivateKeyDer;
use tokio_rustls::TlsAcceptor;

/// Running local TLS proxy. Relays traffic on a background thread until process exit.
pub struct TlsFront {
    url: String,
    certificate: PathBuf,
}

impl TlsFront {
    /// Starts a self-signed HTTPS proxy forwarding to `server` (an `http://host:port` URL).
    pub fn start(server: &str) -> Self {
        // The same ring provider as nw-core uses: see `nw_core::api::Api::new`.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let _ = provider.as_ref().clone().install_default();
        let certified = rcgen::generate_simple_self_signed(vec![
            "127.0.0.1".to_owned(),
            "localhost".to_owned(),
        ])
        .expect("generate self-signed certificate");
        let certificate =
            std::env::temp_dir().join(format!("nw-testkit-{}.pem", uuid::Uuid::new_v4().simple()));
        fs::write(&certificate, certified.cert.pem()).expect("write PEM certificate");

        let key = PrivateKeyDer::Pkcs8(certified.signing_key.serialize_der().into());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("TLS protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![certified.cert.der().clone()], key)
            .expect("build TLS server config");
        let acceptor = TlsAcceptor::from(Arc::new(config));

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local port");
        let port = listener.local_addr().expect("read local addr").port();
        listener
            .set_nonblocking(true)
            .expect("set non-blocking listener");
        let upstream = server
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .to_owned();

        // Run the proxy on its own thread and runtime so blocking test commands cannot starve it.
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build proxy Tokio runtime");
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).expect("adopt listener");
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

    /// Returns the `https://127.0.0.1:<port>` URL of the proxy.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Returns the path to the temporary PEM certificate file for clients to trust.
    pub fn certificate(&self) -> &Path {
        &self.certificate
    }
}

impl Drop for TlsFront {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.certificate);
    }
}
