//! Local SOCKS 5 proxy in front of the test server.
//!
//! It takes every host name to be the test server's, so a client that is given a name no DNS
//! server knows can only have reached the server through this proxy.

use std::{
    net::TcpListener,
    sync::{Arc, Mutex},
    thread,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

/// Running local SOCKS 5 proxy. Relays traffic on a background thread until process exit.
pub struct SocksFront {
    url: String,
    port: u16,
    asked: Arc<Mutex<Vec<String>>>,
}

impl SocksFront {
    /// Starts a SOCKS 5 proxy that connects everyone to `server` (an `http://host:port` URL).
    pub fn start(server: &str) -> Self {
        Self::start_for(server, None)
    }

    /// Starts a SOCKS 5 proxy like [`SocksFront::start`] that only serves clients giving the
    /// user name and password in `login`.
    pub fn start_with_login(server: &str, login: (&'static str, &'static str)) -> Self {
        Self::start_for(server, Some(login))
    }

    fn start_for(server: &str, login: Option<(&'static str, &'static str)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local port");
        let port = listener.local_addr().expect("read local addr").port();
        listener
            .set_nonblocking(true)
            .expect("set non-blocking listener");
        let upstream = server
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .to_owned();
        let asked = Arc::new(Mutex::new(Vec::new()));

        let noted = asked.clone();
        // As in `TlsFront`, a thread and runtime of its own.
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build proxy Tokio runtime");
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).expect("adopt listener");
                loop {
                    let Ok((mut near, _)) = listener.accept().await else {
                        continue;
                    };
                    let (upstream, noted) = (upstream.clone(), noted.clone());
                    tokio::spawn(async move {
                        let Ok(wanted) = greet(&mut near, login).await else {
                            return;
                        };
                        noted.lock().expect("asked hosts").push(wanted);
                        let Ok(mut far) = TcpStream::connect(&upstream).await else {
                            return;
                        };
                        let _ = tokio::io::copy_bidirectional(&mut near, &mut far).await;
                    });
                }
            });
        });
        Self {
            url: format!("socks5h://127.0.0.1:{port}"),
            port,
            asked,
        }
    }

    /// Returns the `socks5h://127.0.0.1:<port>` URL of the proxy.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Returns the port on 127.0.0.1 that the proxy listens on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Returns the `host:port` that each connection so far asked for.
    pub fn asked(&self) -> Vec<String> {
        self.asked.lock().expect("asked hosts").clone()
    }
}

/// Accepts a client, if it gives `login` or none is wanted, and returns the host name and port it
/// asks for.
async fn greet(wire: &mut TcpStream, login: Option<(&str, &str)>) -> std::io::Result<String> {
    let mut start = [0; 2];
    wire.read_exact(&mut start).await?;
    let mut methods = vec![0; start[1].into()];
    wire.read_exact(&mut methods).await?;
    if let Some((username, password)) = login {
        if !methods.contains(&2) {
            wire.write_all(&[5, 0xff]).await?;
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        wire.write_all(&[5, 2]).await?;
        // Version, then each with its length before it.
        wire.read_u8().await?;
        let mut given = [Vec::new(), Vec::new()];
        for text in &mut given {
            *text = vec![0; wire.read_u8().await?.into()];
            wire.read_exact(text).await?;
        }
        let right = given == [username.as_bytes(), password.as_bytes()];
        wire.write_all(&[1, u8::from(!right)]).await?;
        if !right {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
    } else {
        wire.write_all(&[5, 0]).await?;
    }

    // Version, command, reserved, address type, and the length of the name.
    let mut request = [0; 5];
    wire.read_exact(&mut request).await?;
    if request[..4] != [5, 1, 0, 3] {
        return Err(std::io::ErrorKind::Unsupported.into());
    }
    let mut name = vec![0; request[4].into()];
    wire.read_exact(&mut name).await?;
    let port = wire.read_u16().await?;
    wire.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    Ok(format!("{}:{port}", String::from_utf8_lossy(&name)))
}
