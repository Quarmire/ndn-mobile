//! Parse the shared `ndn-trust://` onboarding/pairing envelope into a typed
//! value the host routes to the right flow. The wire/text format lives in the
//! `ndn-trust-envelope` crate so the issuer side (CLIs, dashboard) and the
//! mobile consumers share one source of truth.

use boltffi::export;
use bytes::Bytes;
use ndn_trust_envelope::{CapDirection, Capability, TrustEnvelope};

use crate::types::{NdnError, NdnTrustEnvelope};

/// Stateless parser for `ndn-trust://` payloads. No engine needed — a scanned
/// QR / opened deep-link / pasted string is turned into a typed envelope, then
/// the host calls the matching engine method for that variant.
pub struct NdnTrust;

#[export]
impl NdnTrust {
    /// Parse an `ndn-trust://<kind>/<base64url>` URI (also accepts the legacy
    /// `ndn-ctx:1:…` anchor form and the `https://<domain>/t/<kind>#…`
    /// universal-link mirror). Errors with [`NdnError::Engine`] on a malformed
    /// or unrecognized payload (including a `<kind>` that differs from the
    /// envelope's); on an anchor that is not one `ndn_cert::AnchorLink`
    /// takes — no namespace, no expected fingerprint for a namespace that
    /// is not self-certifying, a misplaced self-certifying component, an
    /// inline context that is not a Data packet; and on an unsigned legacy
    /// anchor (`ndn-ctx:1:` or bare content), which cannot be verified and
    /// is never adopted. An anchor without an inline context, or without a
    /// fingerprint (a self-certifying `/user/<hash>` name alone), parses for
    /// `adopt_context_link`, which fetches the context by name.
    pub fn parse(uri: String) -> Result<NdnTrustEnvelope, NdnError> {
        let env = TrustEnvelope::from_uri(&uri).map_err(NdnError::engine)?;
        convert(env)
    }

    /// Build an `ndn-trust://delegation/…` URI a sponsor shows to a device: the
    /// signed delegation ([`NdnEngine::add_device`](crate::NdnEngine::add_device))
    /// plus the sponsor's public key
    /// ([`principal_public_key`](crate::NdnEngine::principal_public_key)) the
    /// device needs to verify it.
    pub fn build_delegation(signed_delegation: Vec<u8>, principal_pubkey: Vec<u8>) -> String {
        TrustEnvelope::Delegation {
            signed_delegation: Bytes::from(signed_delegation),
            principal_pubkey: Bytes::from(principal_pubkey),
        }
        .to_uri()
    }

    /// Build an `ndn-trust://recovery/…` URI carrying a recovery **bundle** (the
    /// public backup from [`NdnEngine::make_recoverable`](crate::NdnEngine::make_recoverable)).
    /// The recovery *seed* is the secret and is never in the envelope.
    pub fn build_recovery(bundle: Vec<u8>) -> String {
        TrustEnvelope::Recovery {
            bundle: Bytes::from(bundle),
        }
        .to_uri()
    }

    /// Build an `ndn-trust://capability/…` URI for pairing. `is_grant=false` is a
    /// peer's *request* (what it wants + a TTL); `is_grant=true` is the operator's
    /// *grant* acknowledgement, with `grant` carrying the operator's certificate
    /// (signed NDN Data wire) so the peer can learn and verify the key behind the
    /// signatures it later receives. A request's `nonce` is
    /// `ndn_trust_envelope::CAPABILITY_NONCE_LEN` (16) fresh random bytes; a
    /// grant should echo the nonce of the request it answers.
    pub fn build_capability(
        is_grant: bool,
        namespace: String,
        scope_patterns: Vec<String>,
        ttl_secs: u64,
        nonce: Vec<u8>,
        grant: Option<Vec<u8>>,
    ) -> String {
        TrustEnvelope::Capability(Capability {
            direction: if is_grant {
                CapDirection::Grant
            } else {
                CapDirection::Request
            },
            namespace,
            scope_patterns,
            ttl_secs,
            nonce: Bytes::from(nonce),
            grant: grant.map(Bytes::from),
        })
        .to_uri()
    }
}

fn convert(e: TrustEnvelope) -> Result<NdnTrustEnvelope, NdnError> {
    Ok(match e {
        TrustEnvelope::Anchor {
            namespace,
            fingerprint,
            version,
            context_data,
            context_content,
        } => {
            // The anchor rule is ndn-cert's: a namespace, and an expected
            // fingerprint unless the namespace is self-certifying (its name
            // is the hash of the key that signs its genesis).
            let link = ndn_cert::AnchorLink::from_envelope(&TrustEnvelope::Anchor {
                namespace,
                fingerprint,
                version,
                context_data,
                context_content,
            })
            .map_err(|refused| NdnError::engine(format!("anchor link refused: {refused}")))?;
            NdnTrustEnvelope::Anchor {
                namespace: link.namespace.to_string(),
                fingerprint: fingerprint.map(|fp| fp.to_vec()),
                version: link.min_version,
                context_data: link.context_data.map(|data| data.raw().to_vec()),
            }
        }
        TrustEnvelope::Invite {
            ca_prefix,
            identity_namespace,
            token,
            ttl_secs,
            anchor_fingerprint,
            // The device-name hint is not exposed to apps yet.
            device: _,
        } => NdnTrustEnvelope::Invite {
            ca_prefix,
            identity_namespace,
            token,
            ttl_secs,
            anchor_fingerprint: anchor_fingerprint.map(|fp| fp.to_vec()),
        },
        TrustEnvelope::Delegation {
            signed_delegation,
            principal_pubkey,
        } => NdnTrustEnvelope::Delegation {
            signed_delegation: signed_delegation.to_vec(),
            principal_pubkey: principal_pubkey.to_vec(),
        },
        TrustEnvelope::Recovery { bundle } => NdnTrustEnvelope::Recovery {
            bundle: bundle.to_vec(),
        },
        TrustEnvelope::Bag {
            key_name,
            safebag,
            namespace,
            fingerprint,
            lineage,
            lineage_at,
            endpoints,
        } => NdnTrustEnvelope::Bag {
            key_name,
            safebag: safebag.to_vec(),
            namespace,
            fingerprint: fingerprint.map(|fp| fp.to_vec()),
            lineage: lineage.iter().map(|d| d.to_vec()).collect(),
            lineage_at,
            endpoints: endpoints.iter().map(ToString::to_string).collect(),
        },
        TrustEnvelope::Capability(c) => NdnTrustEnvelope::Capability {
            is_grant: matches!(c.direction, CapDirection::Grant),
            namespace: c.namespace,
            scope_patterns: c.scope_patterns,
            ttl_secs: c.ttl_secs,
            nonce: c.nonce.to_vec(),
            grant: c.grant.map(|b| b.to_vec()),
        },
        TrustEnvelope::Intro(_) => {
            return Err(NdnError::engine(
                "this is an introduction code: it is joined by the data layer's join verb with \
                 the whole code, not opened as a trust envelope",
            ));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file recovery kit keeps its namespace, expected fingerprint, its own
    /// copy of the namespace and the Hub's endpoints; a key-migration bag has
    /// none of them.
    #[test]
    fn bag_keeps_namespace_and_fingerprint() {
        let kit = TrustEnvelope::Bag {
            key_name: "/home/bob/KEY/r0011223344556677".into(),
            safebag: Bytes::from_static(b"\x80\x02\x00\x00"),
            namespace: Some("/home/bob".into()),
            fingerprint: Some([7; 32]),
            lineage: vec![Bytes::from_static(b"\x06\x00")],
            lineage_at: Some(1_700_000_000),
            endpoints: vec!["192.0.2.7:6363".parse().unwrap()],
        };
        let NdnTrustEnvelope::Bag {
            key_name,
            namespace,
            fingerprint,
            lineage,
            lineage_at,
            endpoints,
            ..
        } = NdnTrust::parse(kit.to_uri()).unwrap()
        else {
            panic!("expected a bag");
        };
        assert_eq!(key_name, "/home/bob/KEY/r0011223344556677");
        assert_eq!(namespace.as_deref(), Some("/home/bob"));
        assert_eq!(fingerprint, Some(vec![7; 32]));
        assert_eq!(lineage, vec![b"\x06\x00".to_vec()]);
        assert_eq!(lineage_at, Some(1_700_000_000));
        assert_eq!(endpoints, vec!["192.0.2.7:6363".to_string()]);

        let plain = TrustEnvelope::Bag {
            key_name: "/home/bob/admin/phone/KEY/device".into(),
            safebag: Bytes::from_static(b"\x80\x02\x00\x00"),
            namespace: None,
            fingerprint: None,
            lineage: Vec::new(),
            lineage_at: None,
            endpoints: Vec::new(),
        };
        let NdnTrustEnvelope::Bag {
            namespace,
            fingerprint,
            ..
        } = NdnTrust::parse(plain.to_uri()).unwrap()
        else {
            panic!("expected a bag");
        };
        assert_eq!(namespace, None);
        assert_eq!(fingerprint, None);
    }
}
