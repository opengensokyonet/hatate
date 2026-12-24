//! The client's certificate verifier: it takes the server's public key from
//! the leaf certificate and checks nothing else, as `sakuya_interop` does.
//!
//! The handshake still verifies CertificateVerify with that key, so the
//! server proves it holds the leaf's private key. The path to a root, the
//! validity, the purpose and the name go unchecked.

use core::future::{Ready, ready};

use bytes::Bytes;
use kasen_handshake::{
    alert::{AlertDescription, CallsForAlert},
    client::{ServerTarget, offering::VerifierSupport},
    clock::SystemClock,
    message::certificate::CertificateEntry,
    verify::{
        AnchorStore, CertificateVerifier, SubjectPublicKey, public_key::InvalidPublicKeyError,
    },
};
use nitori_crypto_aws_lc::AwsLcBackend;
use rustls_pki_types::CertificateDer;
use sakuya_test_support::verify::test_roots_verifier;
use snafu::{OptionExt as _, ResultExt as _, Snafu};
use webpki::EndEntityCert;

use crate::composition::Synchronization;

/// Hands back the public key of the server's leaf certificate without
/// verifying the chain.
#[derive(Clone, Debug)]
pub(crate) struct LeafKeyVerifier {
    support: VerifierSupport,
}

impl LeafKeyVerifier {
    /// The verifier, accepting the signature schemes the default verifier
    /// accepts on the aws-lc backend.
    pub(crate) fn new() -> Self {
        Self {
            support: test_roots_verifier(
                AwsLcBackend,
                AnchorStore::<Synchronization>::default(),
                SystemClock,
            )
            .support(),
        }
    }

    fn leaf_key(
        certificates: &[CertificateEntry<Bytes>],
    ) -> Result<SubjectPublicKey, LeafKeyError> {
        let leaf = certificates.first().context(NoCertificateSnafu)?;
        let der = CertificateDer::from(leaf.data().as_ref());
        let leaf = EndEntityCert::try_from(&der).context(CertificateSnafu)?;
        SubjectPublicKey::from_spki(leaf.subject_public_key_info().as_ref()).context(KeySnafu)
    }
}

impl CertificateVerifier for LeafKeyVerifier {
    type Error = LeafKeyError;
    type Verifying<'a> = Ready<Result<SubjectPublicKey, LeafKeyError>>;

    fn support(&self) -> VerifierSupport {
        self.support.clone()
    }

    fn verify<'a>(
        &'a self,
        _: &'a ServerTarget,
        certificates: &'a [CertificateEntry<Bytes>],
    ) -> Self::Verifying<'a> {
        ready(Self::leaf_key(certificates))
    }
}

/// The server's leaf certificate gives no public key.
#[derive(Debug, Snafu)]
pub(crate) enum LeafKeyError {
    /// The Certificate message has no certificate.
    #[snafu(display("the server sent no certificate"))]
    NoCertificate,
    /// The leaf is not a certificate rustls-webpki reads.
    #[snafu(display("the leaf certificate cannot be read"))]
    Certificate { source: webpki::Error },
    /// The leaf's public key is not one the handshake verifies with.
    #[snafu(display("the leaf certificate's key is not supported"))]
    Key { source: InvalidPublicKeyError },
}

/// The alerts the default verifier sends for the same failures.
impl CallsForAlert for LeafKeyError {
    fn alert(&self) -> AlertDescription {
        match self {
            Self::NoCertificate => AlertDescription::DECODE_ERROR,
            Self::Certificate { .. } => AlertDescription::BAD_CERTIFICATE,
            Self::Key { .. } => AlertDescription::UNSUPPORTED_CERTIFICATE,
        }
    }
}
