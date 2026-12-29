//! TLS configuration shared by the first connection and reconnects.

use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::crypto::aws_lc_rs::default_provider;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use crate::{Error, Result};

/// TLS settings for [`ConnectOptions::tls`](crate::ConnectOptions::tls).
/// Clones share the parsed credentials and trust store.
#[derive(Clone)]
pub struct TlsOptions {
    pub(crate) name: ServerName<'static>,
    pub(crate) connector: TlsConnector,
}

impl TlsOptions {
    /// Verify the server name or IP address against the supplied PEM CA bundle.
    /// Only certificates in this bundle are trusted. Omit the port from `server_name`.
    pub fn new(server_name: &str, ca_pem: &[u8]) -> Result<Self> {
        Self::build(server_name, ca_pem, None)
    }

    /// Verify the server as in [`Self::new`] and supply a client identity for mutual TLS.
    /// Provide a PEM chain with the client certificate first and an unencrypted PEM key.
    pub fn with_client_auth(
        server_name: &str,
        ca_pem: &[u8],
        chain_pem: &[u8],
        key_pem: &[u8],
    ) -> Result<Self> {
        Self::build(server_name, ca_pem, Some((chain_pem, key_pem)))
    }

    fn build(server_name: &str, ca_pem: &[u8], identity: Option<(&[u8], &[u8])>) -> Result<Self> {
        let name = ServerName::try_from(server_name.to_owned())
            .map_err(|_| Error::InvalidInput("invalid TLS server name"))?;
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca_pem) {
            let cert = cert.map_err(|_| Error::InvalidInput("invalid TLS CA PEM"))?;
            roots.add(cert).map_err(|_| Error::InvalidInput("invalid TLS CA certificate"))?;
        }
        if roots.is_empty() {
            return Err(Error::InvalidInput("TLS requires at least one CA certificate"));
        }
        let builder = ClientConfig::builder_with_provider(default_provider().into())
            .with_safe_default_protocol_versions()
            .map_err(|_| Error::InvalidInput("unsupported TLS protocol versions"))?
            .with_root_certificates(roots);
        let config = if let Some((chain, key)) = identity {
            let certs = CertificateDer::pem_slice_iter(chain)
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|_| Error::InvalidInput("invalid TLS client certificate PEM"))?;
            let key = PrivateKeyDer::from_pem_slice(key)
                .map_err(|_| Error::InvalidInput("invalid TLS client key PEM"))?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|_| Error::InvalidInput("invalid TLS client certificate chain or key"))?
        } else {
            builder.with_no_client_auth()
        };
        Ok(Self { name, connector: TlsConnector::from(std::sync::Arc::new(config)) })
    }
}
