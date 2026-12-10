use std::io;
use std::path::Path;
use std::sync::Arc;

use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

use crate::config::{UpstreamConfig, UpstreamTransport};

pub(super) struct UpstreamTls {
    name: ServerName<'static>,
    connector: TlsConnector,
}

impl UpstreamTls {
    /// Load the trust configuration once per pool, on the configuration worker.
    pub(super) fn from_config(config: &UpstreamConfig) -> io::Result<Option<Self>> {
        if config.transport == UpstreamTransport::Plain {
            if config.tls_server_name.is_some() || config.tls_ca_file.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "upstream TLS settings require transport = \"tls\"",
                ));
            }
            return Ok(None);
        }
        let name = config.tls_server_name.as_ref().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "DoT requires tls_server_name")
        })?;
        let name = ServerName::try_from(name.clone()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid upstream tls_server_name",
            )
        })?;
        let roots = load_roots(config.tls_ca_file.as_deref())?;
        let client = ClientConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
        Ok(Some(Self {
            name,
            connector: TlsConnector::from(Arc::new(client)),
        }))
    }

    pub(super) async fn connect(&self, stream: TcpStream) -> io::Result<TlsStream<TcpStream>> {
        self.connector.connect(self.name.clone(), stream).await
    }
}

fn load_roots(ca_file: Option<&Path>) -> io::Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    if let Some(path) = ca_file {
        let invalid = |error: String| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("tls_ca_file {}: {error}", path.display()),
            )
        };
        for cert in CertificateDer::pem_file_iter(path).map_err(|e| invalid(e.to_string()))? {
            roots
                .add(cert.map_err(|e| invalid(e.to_string()))?)
                .map_err(|e| invalid(e.to_string()))?;
        }
    } else {
        let native = rustls_native_certs::load_native_certs();
        if !native.errors.is_empty() {
            log::warn!("Some system trust store entries could not be loaded for upstream DoT");
        }
        roots.add_parsable_certificates(native.certs);
    }
    if roots.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no trusted certificates for upstream DoT",
        ));
    }
    Ok(roots)
}
