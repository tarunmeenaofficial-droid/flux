//! TLS 1.3 with certificate pinning, the way SSH trusts hosts.
//!
//! The receiver has a long-lived self-signed identity. Senders trust it by its SHA-256
//! fingerprint: either given explicitly (`--fingerprint`), or learned on first contact and
//! stored in a known-hosts file, after which a changed fingerprint is a hard error.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow, bail};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, ring as provider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};

use crate::hash::{hex, sha256};

/// First byte of a TLS ClientHello record; FLUX's own hello starts with `F`.
pub const TLS_RECORD_HANDSHAKE: u8 = 0x16;
/// Name sent in SNI; identity comes from the pinned fingerprint, not from the name.
const SERVER_NAME: &str = "flux";

pub type Fingerprint = [u8; 32];

// `ring` builds everywhere with no C toolchain setup; its provider lacks post-quantum key
// exchange, which rustls flags as deprecated.
#[allow(deprecated)]
fn crypto() -> Arc<CryptoProvider> {
    Arc::new(provider::default_provider())
}

/// The receiver's certificate and private key.
#[derive(Clone)]
pub struct Identity {
    cert: CertificateDer<'static>,
    key: Vec<u8>,
}

impl Identity {
    /// Loads `dir/identity.der` + `dir/identity.key`, creating a new identity on first use.
    pub fn load_or_create(dir: &Path) -> Result<Self> {
        let (cert_path, key_path) = (dir.join("identity.der"), dir.join("identity.key"));
        if let (Ok(cert), Ok(key)) = (fs::read(&cert_path), fs::read(&key_path)) {
            return Ok(Self {
                cert: CertificateDer::from(cert),
                key,
            });
        }
        let id = Self::generate()?;
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        write_private(&key_path, &id.key)?;
        fs::write(&cert_path, id.cert.as_ref())?;
        Ok(id)
    }

    /// A fresh in-memory identity.
    pub fn generate() -> Result<Self> {
        let ck = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_string()])?;
        Ok(Self {
            cert: ck.cert.der().clone(),
            key: ck.signing_key.serialize_der(),
        })
    }

    pub fn fingerprint(&self) -> Fingerprint {
        sha256(self.cert.as_ref())
    }

    pub fn server_config(&self) -> Result<Arc<ServerConfig>> {
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.clone()));
        let cfg = ServerConfig::builder_with_provider(crypto())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(vec![self.cert.clone()], key)?;
        Ok(Arc::new(cfg))
    }
}

#[cfg(unix)]
fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?
        .write_all(data)
}

#[cfg(not(unix))]
fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    fs::write(path, data)
}

/// Default folder for FLUX's own files (`~/.flux`).
pub fn config_dir() -> PathBuf {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .unwrap_or_else(|| ".".into());
    PathBuf::from(home).join(".flux")
}

/// `ab12cd34 ef56…`: the full SHA-256 in groups of 8 hex digits.
pub fn format_fingerprint(fp: &Fingerprint) -> String {
    let h = hex(fp);
    h.as_bytes()
        .chunks(8)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Accepts 64 hex digits with any spaces or colons in between.
pub fn parse_fingerprint(s: &str) -> Result<Fingerprint> {
    let digits: String = s
        .chars()
        .filter(|c| !matches!(c, ' ' | ':' | '-'))
        .collect();
    if digits.len() != 64 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("a fingerprint is 64 hex digits (as printed by `flux serve`)");
    }
    let mut fp = [0u8; 32];
    for (i, b) in fp.iter_mut().enumerate() {
        *b = u8::from_str_radix(&digits[i * 2..i * 2 + 2], 16)?;
    }
    Ok(fp)
}

/// How a sender decides to trust a receiver.
#[derive(Debug, Clone)]
pub enum Trust {
    /// Only this exact certificate.
    Pinned(Fingerprint),
    /// Trust on first use, remembered in this known-hosts file.
    KnownHosts(PathBuf),
    /// No TLS at all (trusted networks and benchmarks).
    Plain,
}

/// Certificate verifier that accepts exactly one fingerprint, or (when `expected` is None)
/// records whatever it sees so the caller can apply trust-on-first-use.
#[derive(Debug)]
pub struct PinVerifier {
    expected: Option<Fingerprint>,
    seen: Mutex<Option<Fingerprint>>,
    provider: Arc<CryptoProvider>,
}

impl PinVerifier {
    pub fn seen(&self) -> Option<Fingerprint> {
        *self.seen.lock().unwrap()
    }
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let fp = sha256(end_entity.as_ref());
        *self.seen.lock().unwrap() = Some(fp);
        match self.expected {
            Some(want) if want != fp => Err(rustls::Error::General(format!(
                "receiver fingerprint is {} but {} was expected",
                format_fingerprint(&fp),
                format_fingerprint(&want)
            ))),
            _ => Ok(ServerCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Client config pinned to `expected` (or recording, if None), plus the verifier to read back.
pub fn client_config(
    expected: Option<Fingerprint>,
) -> Result<(Arc<ClientConfig>, Arc<PinVerifier>)> {
    let provider = crypto();
    let verifier = Arc::new(PinVerifier {
        expected,
        seen: Mutex::new(None),
        provider: Arc::clone(&provider),
    });
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    Ok((Arc::new(cfg), verifier))
}

pub fn server_name() -> ServerName<'static> {
    ServerName::try_from(SERVER_NAME).expect("valid name")
}

/// `host:port fingerprint` lines, like SSH's known_hosts.
pub struct KnownHosts {
    path: PathBuf,
}

impl KnownHosts {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn get(&self, host: &str) -> Option<Fingerprint> {
        let text = fs::read_to_string(&self.path).ok()?;
        text.lines()
            .filter_map(|l| l.split_once(' '))
            .find(|(h, _)| *h == host)
            .and_then(|(_, fp)| parse_fingerprint(fp).ok())
    }

    pub fn add(&self, host: &str, fp: &Fingerprint) -> Result<()> {
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir)?;
        }
        let mut text = fs::read_to_string(&self.path).unwrap_or_default();
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text += &format!("{host} {}\n", hex(fp));
        fs::write(&self.path, text).with_context(|| format!("writing {}", self.path.display()))
    }
}

/// Turns a TLS error buried in an I/O error into a readable message.
pub fn explain(e: io::Error) -> anyhow::Error {
    match e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) {
        Some(t) => anyhow!("TLS: {t}"),
        None => e.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_format_roundtrip() {
        let fp = sha256(b"x");
        let s = format_fingerprint(&fp);
        assert_eq!(s.split(' ').count(), 8);
        assert_eq!(parse_fingerprint(&s).unwrap(), fp);
        assert_eq!(parse_fingerprint(&hex(&fp).to_uppercase()).unwrap(), fp);
        assert!(parse_fingerprint("abc").is_err());
    }

    #[test]
    fn identity_persists() {
        let d = tempfile::tempdir().unwrap();
        let a = Identity::load_or_create(d.path()).unwrap();
        let b = Identity::load_or_create(d.path()).unwrap();
        assert_eq!(a.fingerprint(), b.fingerprint());
        assert_ne!(a.fingerprint(), Identity::generate().unwrap().fingerprint());
    }

    #[test]
    fn known_hosts() {
        let d = tempfile::tempdir().unwrap();
        let k = KnownHosts::new(d.path().join("known_hosts"));
        assert!(k.get("h:1").is_none());
        let fp = sha256(b"a");
        k.add("h:1", &fp).unwrap();
        k.add("h:2", &sha256(b"b")).unwrap();
        assert_eq!(k.get("h:1"), Some(fp));
        assert_eq!(k.get("h:2"), Some(sha256(b"b")));
    }
}
