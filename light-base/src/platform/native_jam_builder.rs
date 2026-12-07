// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

//! One direct builder-to-guarantor exchange over the JAMNP-S QUIC transport.

use super::{JamBuilderError, JamBuilderStream, native_webtransport::Runtime};
use futures_util::future::BoxFuture;
use quinn::{ClientConfig, Endpoint, RecvStream, SendStream, TransportConfig, VarInt};
use rustls::{
    DigitallySignedStruct, Error as TlsError, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature_with_raw_key},
    pki_types::{
        CertificateDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime,
    },
};
use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};
use x509_parser::{
    extensions::GeneralName, oid_registry::OID_SIG_ED25519, parse_x509_certificate,
    x509::SubjectPublicKeyInfo,
};

const WRITE_ERR: JamBuilderError = JamBuilderError("CE 133 write failed");
const TLS_ERR: JamBuilderError = JamBuilderError("JAM builder TLS configuration failed");
const MAX_PACKAGE_BYTES: usize = 200 * 1024;
const MAX_EXTRINSIC_BYTES: usize = 13_791_360;

/// JAMNP-S prints the little-endian integer least significant base-32 digit first.
fn peer_name(key: &[u8; 32]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut name = String::with_capacity(53);
    name.push('e');
    for offset in (0..256).step_by(5) {
        let byte = offset / 8;
        let bit = offset % 8;
        let pair = u16::from_le_bytes([key[byte], key.get(byte + 1).copied().unwrap_or(0)]);
        name.push(char::from(ALPHABET[usize::from((pair >> bit) & 31)]));
    }
    name
}

fn builder_alpn(genesis: [u8; 32]) -> Vec<u8> {
    format!("jamnp-s/1/{}/builder", hex::encode(&genesis[..4])).into_bytes()
}

#[derive(Debug)]
struct GuarantorVerifier {
    key: [u8; 32],
    algorithms: WebPkiSupportedAlgorithms,
}

fn bad_cert() -> TlsError {
    TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding)
}

/// JAMNP-S identifies peers by the on-chain key and a transcript signature. The
/// certificate issuer and serial number carry no identity information.
fn peer_spki<'a>(
    der: &'a CertificateDer<'_>,
    expected_key: Option<&[u8; 32]>,
) -> Result<SubjectPublicKeyInfo<'a>, TlsError> {
    let (tail, cert) = parse_x509_certificate(der.as_ref()).map_err(|_| bad_cert())?;
    let spki = &cert.tbs_certificate.subject_pki;
    if !tail.is_empty()
        || cert.signature_algorithm.algorithm != OID_SIG_ED25519
        || cert.signature_algorithm.parameters.is_some()
        || cert.tbs_certificate.signature.algorithm != OID_SIG_ED25519
        || cert.tbs_certificate.signature.parameters.is_some()
        || spki.algorithm.algorithm != OID_SIG_ED25519
        || spki.algorithm.parameters.is_some()
        || spki.subject_public_key.unused_bits != 0
    {
        return Err(bad_cert());
    }
    let raw_key: &[u8; 32] = spki
        .subject_public_key
        .data
        .as_ref()
        .try_into()
        .map_err(|_| bad_cert())?;
    let san = cert
        .subject_alternative_name()
        .map_err(|_| bad_cert())?
        .ok_or_else(bad_cert)?;
    let derived_name = peer_name(raw_key);
    if expected_key.is_some_and(|key| key != raw_key)
        || san.value.general_names.as_slice() != [GeneralName::DNSName(&derived_name)]
    {
        return Err(TlsError::InvalidCertificate(
            rustls::CertificateError::ApplicationVerificationFailure,
        ));
    }
    Ok(cert.tbs_certificate.subject_pki)
}

impl ServerCertVerifier for GuarantorVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        peer_spki(end_entity, Some(&self.key))?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("JAM builder requires TLS 1.3".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        if signed.scheme != SignatureScheme::ED25519 {
            return Err(TlsError::General("JAM builder requires Ed25519".into()));
        }
        let spki = peer_spki(certificate, Some(&self.key))?;
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(spki.raw),
            signed,
            &self.algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

fn identity() -> Result<
    (
        CertificateDer<'static>,
        PrivatePkcs8KeyDer<'static>,
        [u8; 32],
    ),
    JamBuilderError,
> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).map_err(|_| TLS_ERR)?;
    let public: [u8; 32] = key.public_key_raw().try_into().map_err(|_| TLS_ERR)?;
    let certificate = rcgen::CertificateParams::new(vec![peer_name(&public)])
        .and_then(|params| params.self_signed(&key))
        .map_err(|_| TLS_ERR)?;
    Ok((
        certificate.der().clone(),
        key.serialize_der().into(),
        public,
    ))
}

fn client_config(
    genesis: [u8; 32],
    expected_key: [u8; 32],
) -> Result<ClientConfig, JamBuilderError> {
    let provider = rustls::crypto::ring::default_provider();
    let verifier = Arc::new(GuarantorVerifier {
        key: expected_key,
        algorithms: provider.signature_verification_algorithms,
    });
    let (certificate, private_key, _) = identity()?;
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| TLS_ERR)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![certificate], private_key.into())
        .map_err(|_| TLS_ERR)?;
    tls.alpn_protocols = vec![builder_alpn(genesis)];
    tls.resumption = rustls::client::Resumption::disabled();
    let mut config = ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|_| TLS_ERR)?,
    ));
    let mut transport = TransportConfig::default();
    transport.max_concurrent_bidi_streams(0u32.into());
    transport.max_concurrent_uni_streams(0u32.into());
    transport.stream_receive_window(1024u32.into());
    transport.receive_window(4096u32.into());
    transport.send_window(4 * 1024 * 1024);
    config.transport_config(Arc::new(transport));
    Ok(config)
}

pub(super) async fn open(
    runtime: &Runtime,
    genesis: [u8; 32],
    remote: SocketAddr,
    expected_key: [u8; 32],
) -> Result<Box<dyn JamBuilderStream>, JamBuilderError> {
    let local_address = if remote.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let config = client_config(genesis, expected_key)?;
    let (endpoint, connecting) = runtime
        .with_runtime(|runtime| {
            // Quinn uses the current Tokio context to start both drivers. Its
            // futures can then be polled by the binding's non-Tokio owner.
            let _context = runtime.enter();
            let endpoint = Endpoint::client(local_address)
                .map_err(|_| JamBuilderError("JAM UDP socket unavailable"))?;
            let connecting = endpoint
                .connect_with(config, remote, &peer_name(&expected_key))
                .map_err(|_| JamBuilderError("JAM guarantor connection could not start"))?;
            Ok::<_, JamBuilderError>((endpoint, connecting))
        })
        .map_err(|_| JamBuilderError("JAM QUIC runtime unavailable"))??;
    let connection = connecting
        .await
        .map_err(|_| JamBuilderError("JAM guarantor QUIC handshake failed"))?;
    let (send, receive) = connection
        .open_bi()
        .await
        .map_err(|_| JamBuilderError("JAM guarantor stream could not open"))?;
    Ok(Box::new(BuilderStream {
        send,
        receive,
        connection,
        _endpoint: endpoint,
        complete: false,
    }))
}

struct BuilderStream {
    send: SendStream,
    receive: RecvStream,
    connection: quinn::Connection,
    _endpoint: Endpoint,
    complete: bool,
}

impl Drop for BuilderStream {
    fn drop(&mut self) {
        if !self.complete {
            // Quinn's SendStream would otherwise emit FIN on drop. A locally
            // aborted exchange must reset its writer and stop its reader.
            let _ = self.send.reset(VarInt::from_u32(0));
            let _ = self.receive.stop(VarInt::from_u32(0));
        }
        self.connection.close(VarInt::from_u32(0), b"");
    }
}

impl JamBuilderStream for BuilderStream {
    fn submit(
        mut self: Box<Self>,
        core: u16,
        package: Vec<u8>,
        extrinsics: Vec<u8>,
    ) -> BoxFuture<'static, Result<(), JamBuilderError>> {
        Box::pin(async move {
            if package.is_empty()
                || package.len() > MAX_PACKAGE_BYTES
                || extrinsics.len() > MAX_EXTRINSIC_BYTES
            {
                return Err(JamBuilderError(
                    "CE 133 message exceeds the protocol bounds",
                ));
            }
            let mut first_header = [0; 7];
            first_header[0] = 133;
            first_header[1..5].copy_from_slice(&((package.len() + 2) as u32).to_le_bytes());
            first_header[5..7].copy_from_slice(&core.to_le_bytes());
            let second_header = (extrinsics.len() as u32).to_le_bytes();
            for chunk in [&first_header[..], &package, &second_header[..], &extrinsics] {
                self.send.write_all(chunk).await.map_err(|_| WRITE_ERR)?;
            }
            self.send.finish().map_err(|_| WRITE_ERR)?;

            if self
                .receive
                .read(&mut [0])
                .await
                .map_err(|_| JamBuilderError("CE 133 peer reset the acknowledgment"))?
                .is_some()
            {
                return Err(JamBuilderError("CE 133 acknowledgment contained bytes"));
            }
            if self.send.stopped().await.map_err(|_| WRITE_ERR)?.is_some() {
                return Err(JamBuilderError("CE 133 peer stopped the upload"));
            }
            self.complete = true;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quinn::ServerConfig;
    use rustls::{
        DistinguishedName,
        server::danger::{ClientCertVerified, ClientCertVerifier},
    };
    use std::time::Duration;

    const GENESIS: [u8; 32] = [0x12; 32];
    const ALPN: &[u8] = b"jamnp-s/1/12121212/builder";
    const TIMEOUT: Duration = Duration::from_secs(8);

    #[derive(Debug)]
    struct BuilderCertificate;
    impl ClientCertVerifier for BuilderCertificate {
        fn root_hint_subjects(&self) -> &[DistinguishedName] {
            &[]
        }

        fn verify_client_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: UnixTime,
        ) -> Result<ClientCertVerified, TlsError> {
            peer_spki(end_entity, None)?;
            Ok(ClientCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, TlsError> {
            panic!("TLS 1.2 negotiated on raw QUIC")
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            certificate: &CertificateDer<'_>,
            signed: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, TlsError> {
            let spki = peer_spki(certificate, None)?;
            verify_tls13_signature_with_raw_key(
                message,
                &SubjectPublicKeyInfoDer::from(spki.raw),
                signed,
                &rustls::crypto::ring::default_provider().signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ED25519]
        }
    }

    fn server() -> (Endpoint, SocketAddr, [u8; 32]) {
        let (certificate, key, public) = identity().unwrap();
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(Arc::new(BuilderCertificate))
        .with_single_cert(vec![certificate], key.into())
        .unwrap();
        tls.alpn_protocols = vec![ALPN.to_vec()];
        let config = ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
        ));
        let endpoint = Endpoint::server(config, (Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        let address = endpoint.local_addr().unwrap();
        (endpoint, address, public)
    }

    #[derive(Clone, Copy)]
    enum Response {
        Fin,
        Reset,
        ExtraByte,
    }

    async fn exchange(extrinsics: Vec<u8>, response: Response) -> Result<(), JamBuilderError> {
        let (server, address, key) = server();
        let runtime = Runtime::new();
        // Implicit length ordering is asserted from the peer side, independently
        // of the framing code. The mock consumes the bytes opaquely.
        let expected = extrinsics.clone();
        let responder = async {
            let connection = server.accept().await.unwrap().await.unwrap();
            let handshake = connection
                .handshake_data()
                .unwrap()
                .downcast::<quinn::crypto::rustls::HandshakeData>()
                .unwrap();
            assert_eq!(handshake.protocol.as_deref(), Some(ALPN));
            let (mut send, mut receive) = connection.accept_bi().await.unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(1), connection.accept_bi())
                    .await
                    .is_err()
            );
            let data = receive.read_to_end(expected.len() + 14).await.unwrap();
            assert_eq!(
                &data[..10],
                &[133, 5, 0, 0, 0, 0x34, 0x12, 0xad, 0x01, 0xff]
            );
            assert_eq!(&data[10..14], &(expected.len() as u32).to_le_bytes());
            assert_eq!(&data[14..], expected.as_slice());
            match response {
                Response::Reset => send.reset(42u32.into()).unwrap(),
                Response::Fin => send.finish().unwrap(),
                Response::ExtraByte => {
                    send.write_all(&[0]).await.unwrap();
                    send.finish().unwrap();
                }
            }
            // Keep the mock connection alive until its response reaches the builder.
            connection.closed().await;
        };
        let request = async {
            open(&runtime, GENESIS, address, key)
                .await
                .unwrap()
                .submit(0x1234, vec![0xad, 0x01, 0xff], extrinsics)
                .await
        };
        let (_, result) = tokio::time::timeout(TIMEOUT, async { tokio::join!(responder, request) })
            .await
            .expect("builder exchange stalled");
        runtime.shutdown();
        result
    }

    #[tokio::test]
    async fn independent_peer_observes_two_messages_and_both_fins() {
        assert_eq!(exchange(Vec::new(), Response::Fin).await, Ok(()));
        assert_eq!(
            exchange(vec![0x6a; 128 * 1024], Response::Fin).await,
            Ok(())
        );
    }

    #[tokio::test]
    async fn platform_builder_runs_from_a_non_tokio_owner() {
        use crate::platform::{DefaultPlatform, PlatformRef};

        let (server, address, key) = server();
        let (completed, outcome) = tokio::sync::oneshot::channel();
        let owner = std::thread::spawn(move || {
            assert!(tokio::runtime::Handle::try_current().is_err());
            let platform = DefaultPlatform::new("ce133-test".into(), "0".into());
            let result = futures_lite::future::block_on(futures_lite::future::or(
                async {
                    platform
                        .open_jam_builder(GENESIS, address, key)
                        .await?
                        .submit(0, vec![0xff], Vec::new())
                        .await
                },
                async {
                    platform.sleep(TIMEOUT).await;
                    Err(JamBuilderError("JAM builder test timed out"))
                },
            ));
            let _ = completed.send(result);
            platform.shutdown().unwrap();
        });
        tokio::time::timeout(TIMEOUT, async {
            let connection = server.accept().await.unwrap().await.unwrap();
            let (mut send, mut receive) = connection.accept_bi().await.unwrap();
            assert_eq!(
                receive.read_to_end(12).await.unwrap(),
                [133, 3, 0, 0, 0, 0, 0, 0xff, 0, 0, 0, 0]
            );
            send.finish().unwrap();
            assert_eq!(outcome.await.unwrap(), Ok(()));
        })
        .await
        .unwrap();
        owner.join().unwrap();
    }

    #[tokio::test]
    async fn reset_or_data_is_not_a_clean_acknowledgment() {
        assert!(exchange(Vec::new(), Response::Reset).await.is_err());
        assert!(exchange(Vec::new(), Response::ExtraByte).await.is_err());
    }

    #[tokio::test]
    async fn an_unpinned_guarantor_cannot_open_a_stream() {
        let (server, address, mut key) = server();
        key[1] ^= 1;
        let runtime = Runtime::new();
        let reject = async {
            assert!(server.accept().await.unwrap().await.is_err());
        };
        tokio::time::timeout(TIMEOUT, async {
            let (_, result) = tokio::join!(reject, open(&runtime, GENESIS, address, key));
            assert!(result.is_err());
        })
        .await
        .unwrap();
        runtime.shutdown();
    }

    #[tokio::test]
    async fn dropping_submission_closes_its_pending_exchange() {
        let (server, address, key) = server();
        let runtime = Runtime::new();
        let (received, uploaded) = tokio::sync::oneshot::channel();
        let responder = async {
            let connection = server.accept().await.unwrap().await.unwrap();
            let (_send, mut receive) = connection.accept_bi().await.unwrap();
            assert_eq!(receive.read_to_end(12).await.unwrap().len(), 12);
            received.send(()).unwrap();
            connection.closed().await
        };
        let request = async {
            let stream = open(&runtime, GENESIS, address, key).await.unwrap();
            let mut submission = stream.submit(0, vec![0xff], Vec::new());
            tokio::select! {
                result = &mut submission => panic!("unexpected completion before acknowledgment: {result:?}"),
                result = uploaded => result.unwrap(),
            }
            drop(submission);
        };
        tokio::time::timeout(TIMEOUT, async { tokio::join!(responder, request) })
            .await
            .unwrap();
        runtime.shutdown();
    }

    #[test]
    fn ed25519_san_uses_the_chain_peer_name_encoding() {
        let key = core::array::from_fn(|index| index as u8);
        assert_eq!(
            peer_name(&key),
            "eaiaeqbqafqboaeebkycyqgybpaecbjmcuifmrladzqgwboud6yha"
        );
    }

    #[test]
    fn a_zero_serial_keeps_the_key_and_san_checks() {
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let key = pair.public_key_raw().try_into().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![peer_name(&key)]).unwrap();
        params.serial_number = Some(0u64.into());
        let certificate = params.self_signed(&pair).unwrap();
        assert!(peer_spki(certificate.der(), Some(&key)).is_ok());

        let wrong_name = rcgen::CertificateParams::new(vec![peer_name(&[0x12; 32])]).unwrap();
        let certificate = wrong_name.self_signed(&pair).unwrap();
        assert!(peer_spki(certificate.der(), Some(&key)).is_err());
    }
}
