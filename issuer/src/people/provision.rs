//! Provisioning `nl-people` (sign-in.md, "`nl-people`"): as the issuer is
//! provisioned (issuer.md, "Provisioning an issuer"), its keys are made
//! where they are used and never leave, and the ceremony sees only their
//! public halves and signs them.
//!
//! 1. The ceremony writes a **request**: the cluster's issuer name, the
//!    SHA-256 of the issuer root's and the People root's
//!    SubjectPublicKeyInfos, and a one-time code. Magic `NLPEOU01`.
//! 2. `nl-people provision` makes its server key and the People
//!    intermediate's key, and shows a **block**: the code and the two
//!    public keys, with a fingerprint, in the issuer block's form.
//! 3. The ceremony signs the server leaf under the issuer root for
//!    `people.<issuer>` (never the issuer's own name), the People
//!    intermediate under the People root, and writes an **answer**: those
//!    two, both roots and the current operator list. Magic `NLPEOA01`.
//!
//! Both use the issuer's partition layout ([`crate::provision::frame`]).
//! What carries them to the machine is not settled: the init gives the
//! config partition to one service on a machine, the issuer's provisioning
//! (issuer.md, "Changes this design needs elsewhere").

use std::fmt::Write as _;

use ninelives_join::der as join_der;
use ninelives_join::keys::SPKI_LEN;
use ninelives_join::records::{self, Record};
use ring::rand::SecureRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
use rustls_pki_types::{CertificateDer, ServerName};
use sha2::{Digest, Sha256};
use webpki::EndEntityCert;
use zeroize::Zeroizing;

use super::roster::{Cluster, Roster};
use crate::cert::{CaError, CaKey};
use crate::entry::{Hash, valid_dns_name};
use crate::provision::{
    Code, ProvisionError, check_dates, check_root, check_server_leaf, frame, spki, unframe,
};

/// The request's magic.
pub const REQUEST_MAGIC: [u8; 8] = *b"NLPEOU01";
/// The answer's magic.
pub const ANSWER_MAGIC: [u8; 8] = *b"NLPEOA01";
/// The longest request body: a name, two fingerprints and a code.
pub const MAX_REQUEST: usize = 1024;
/// The longest answer body: four certificates and an operator list of up
/// to 16 KiB.
pub const MAX_ANSWER: usize = 32 * 1024;
/// The first line of the block `nl-people` shows.
pub const BLOCK_HEADER: &str = "nl-people provisioning block v1";
const BLOCK_LINE: usize = 64;

mod request_tag {
    pub(super) const ISSUER: u16 = 1;
    pub(super) const ISSUER_ROOT: u16 = 2;
    pub(super) const PEOPLE_ROOT: u16 = 3;
    pub(super) const CODE: u16 = 4;
}

mod block_tag {
    pub(super) const CODE: u16 = 1;
    pub(super) const SERVER: u16 = 2;
    pub(super) const INTERMEDIATE: u16 = 3;
}

/// The answer's tags, which [`ProvisionError::Certificate`] names.
pub mod answer_tag {
    /// The one-time code.
    pub const CODE: u16 = 1;
    /// `nl-people`'s server leaf.
    pub const SERVER: u16 = 2;
    /// The issuer root's certificate.
    pub const ISSUER_ROOT: u16 = 3;
    /// The People intermediate.
    pub const INTERMEDIATE: u16 = 4;
    /// The People root.
    pub const PEOPLE_ROOT: u16 = 5;
    /// The operator list.
    pub const OPERATORS: u16 = 6;
}

/// What the ceremony asks `nl-people` to be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The cluster's issuer name.
    pub issuer: String,
    /// The issuer root's fingerprint: operator lists and the server leaf
    /// are checked against it.
    pub issuer_root: Hash,
    /// The People root's fingerprint.
    pub people_root: Hash,
    /// The one-time code.
    pub code: Code,
}

fn one<'a>(recs: &[Record<'a>], tag: u16) -> Result<&'a [u8], ProvisionError> {
    let mut found = recs.iter().filter(|r| r.tag == tag);
    match (found.next(), found.next()) {
        (Some(r), None) => Ok(r.content),
        _ => Err(ProvisionError::Field(tag)),
    }
}

fn exact<const N: usize>(tag: u16, content: &[u8]) -> Result<[u8; N], ProvisionError> {
    content.try_into().map_err(|_| ProvisionError::Field(tag))
}

impl Request {
    /// Reads a request from a partition.
    ///
    /// # Errors
    ///
    /// See [`ProvisionError`].
    pub fn read(partition: &[u8]) -> Result<Request, ProvisionError> {
        let body = unframe(REQUEST_MAGIC, partition, MAX_REQUEST)?;
        Request::from_body(body)
    }

    /// Reads a request's body, as kept while its answer is awaited.
    ///
    /// # Errors
    ///
    /// See [`ProvisionError`].
    pub fn from_body(body: &[u8]) -> Result<Request, ProvisionError> {
        use request_tag as t;
        let recs = records::split(body, t::CODE, &[])?;
        let issuer = std::str::from_utf8(one(&recs, t::ISSUER)?)
            .ok()
            .filter(|n| {
                !n.is_empty() && valid_dns_name(n) && valid_dns_name(&super::server_name(n))
            })
            .ok_or(ProvisionError::Field(t::ISSUER))?;
        Ok(Request {
            issuer: issuer.to_owned(),
            issuer_root: exact(t::ISSUER_ROOT, one(&recs, t::ISSUER_ROOT)?)?,
            people_root: exact(t::PEOPLE_ROOT, one(&recs, t::PEOPLE_ROOT)?)?,
            code: exact(t::CODE, one(&recs, t::CODE)?)?,
        })
    }

    /// The request's body.
    ///
    /// # Errors
    ///
    /// A field too long for a record.
    pub fn body(&self) -> Result<Vec<u8>, ProvisionError> {
        use request_tag as t;
        let mut body = Vec::new();
        records::push(&mut body, t::ISSUER, self.issuer.as_bytes())?;
        records::push(&mut body, t::ISSUER_ROOT, &self.issuer_root)?;
        records::push(&mut body, t::PEOPLE_ROOT, &self.people_root)?;
        records::push(&mut body, t::CODE, &self.code)?;
        Ok(body)
    }

    /// The request as the ceremony writes it to a partition.
    ///
    /// # Errors
    ///
    /// A field breaks a rule [`Request::read`] holds it to.
    pub fn write(&self) -> Result<Vec<u8>, ProvisionError> {
        let partition = frame(REQUEST_MAGIC, &self.body()?, MAX_REQUEST)?;
        if Request::read(&partition)? != *self {
            return Err(ProvisionError::Layout);
        }
        Ok(partition)
    }

    /// Whose operator lists are this cluster's.
    #[must_use]
    pub fn cluster(&self) -> Cluster {
        Cluster {
            issuer: self.issuer.clone(),
            issuer_root: self.issuer_root,
        }
    }
}

/// The two keys `nl-people` makes, as PKCS#8.
pub struct Made {
    /// Its server key, for its TLS certificate.
    pub server: Zeroizing<Vec<u8>>,
    /// The People intermediate's key.
    pub intermediate: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for Made {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Made { .. }")
    }
}

impl Made {
    /// Makes both keys.
    ///
    /// # Errors
    ///
    /// [`ProvisionError::Key`].
    pub fn generate(rng: &dyn SecureRandom) -> Result<Made, ProvisionError> {
        let make = || {
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, rng)
                .map(|d| Zeroizing::new(d.as_ref().to_vec()))
                .map_err(|_| ProvisionError::Key)
        };
        Ok(Made {
            server: make()?,
            intermediate: make()?,
        })
    }

    /// The block for `code`.
    ///
    /// # Errors
    ///
    /// A key does not read.
    pub fn block(&self, code: &Code) -> Result<Block, ProvisionError> {
        let key =
            |pkcs8: &[u8]| spki(pkcs8, &ECDSA_P256_SHA256_ASN1_SIGNING).ok_or(ProvisionError::Key);
        Ok(Block {
            code: *code,
            server: key(&self.server)?,
            intermediate: key(&self.intermediate)?,
        })
    }
}

/// The public half of a provisioning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    /// The request's code.
    pub code: Code,
    /// The server key.
    pub server: [u8; SPKI_LEN],
    /// The People intermediate's key.
    pub intermediate: [u8; SPKI_LEN],
}

impl Block {
    fn records(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        for (tag, content) in [
            (block_tag::CODE, self.code.as_slice()),
            (block_tag::SERVER, self.server.as_slice()),
            (block_tag::INTERMEDIATE, self.intermediate.as_slice()),
        ] {
            // Every length is fixed and far below a record's limit.
            let _ = records::push(&mut out, tag, content);
        }
        out
    }

    /// The first 16 bytes of the SHA-256 of the records, in hex groups of
    /// four, as the issuer's block shows its own.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let digest = Sha256::digest(self.records());
        let mut out = String::with_capacity(40);
        for (i, pair) in digest.get(..16).unwrap_or_default().chunks(2).enumerate() {
            if i > 0 {
                out.push('-');
            }
            for b in pair {
                let _ = write!(out, "{b:02x}");
            }
        }
        out
    }

    /// The block as it is shown: the header, the records in base64url at
    /// 64 characters a line, and the fingerprint.
    #[must_use]
    pub fn text(&self) -> String {
        let encoded = crate::assertion::base64url(&self.records());
        let mut out = String::with_capacity(encoded.len().saturating_add(128));
        out.push_str(BLOCK_HEADER);
        out.push('\n');
        for line in encoded.as_bytes().chunks(BLOCK_LINE) {
            out.push_str(std::str::from_utf8(line).unwrap_or_default());
            out.push('\n');
        }
        out.push_str("fingerprint ");
        out.push_str(&self.fingerprint());
        out.push('\n');
        out
    }

    /// Reads the records of a block whose text was decoded from base64url.
    ///
    /// # Errors
    ///
    /// [`ProvisionError::Field`].
    pub fn from_records(bytes: &[u8]) -> Result<Block, ProvisionError> {
        use block_tag as t;
        let recs = records::split(bytes, t::INTERMEDIATE, &[])?;
        Ok(Block {
            code: exact(t::CODE, one(&recs, t::CODE)?)?,
            server: exact(t::SERVER, one(&recs, t::SERVER)?)?,
            intermediate: exact(t::INTERMEDIATE, one(&recs, t::INTERMEDIATE)?)?,
        })
    }
}

/// The ceremony's answer, read but not yet checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// The request's code.
    pub code: Code,
    /// The server leaf, signed by the issuer root for `people.<issuer>`.
    pub server: Vec<u8>,
    /// The issuer root's certificate.
    pub issuer_root: Vec<u8>,
    /// The People intermediate, signed by the People root.
    pub intermediate: Vec<u8>,
    /// The People root's certificate.
    pub people_root: Vec<u8>,
    /// The current operator list.
    pub operators: Vec<u8>,
}

/// An answer that checked.
pub struct Checked {
    /// The People CA, with its key.
    pub ca: CaKey,
    /// The roster the operator list starts.
    pub roster: Roster,
}

impl std::fmt::Debug for Checked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Checked { .. }")
    }
}

impl Answer {
    /// Reads an answer from a partition.
    ///
    /// # Errors
    ///
    /// See [`ProvisionError`].
    pub fn read(partition: &[u8]) -> Result<Answer, ProvisionError> {
        use answer_tag as t;
        let body = unframe(ANSWER_MAGIC, partition, MAX_ANSWER)?;
        let recs = records::split(body, t::OPERATORS, &[])?;
        let cert = |tag: u16| -> Result<Vec<u8>, ProvisionError> {
            let c = one(&recs, tag)?;
            join_der::parse(c).map_err(|_| ProvisionError::Field(tag))?;
            Ok(c.to_vec())
        };
        Ok(Answer {
            code: exact(t::CODE, one(&recs, t::CODE)?)?,
            server: cert(t::SERVER)?,
            issuer_root: cert(t::ISSUER_ROOT)?,
            intermediate: cert(t::INTERMEDIATE)?,
            people_root: cert(t::PEOPLE_ROOT)?,
            operators: one(&recs, t::OPERATORS)?.to_vec(),
        })
    }

    /// The answer as the ceremony writes it to a partition.
    ///
    /// # Errors
    ///
    /// A field breaks a rule [`Answer::read`] holds it to.
    pub fn write(&self) -> Result<Vec<u8>, ProvisionError> {
        use answer_tag as t;
        let mut body = Vec::new();
        records::push(&mut body, t::CODE, &self.code)?;
        records::push(&mut body, t::SERVER, &self.server)?;
        records::push(&mut body, t::ISSUER_ROOT, &self.issuer_root)?;
        records::push(&mut body, t::INTERMEDIATE, &self.intermediate)?;
        records::push(&mut body, t::PEOPLE_ROOT, &self.people_root)?;
        records::push(&mut body, t::OPERATORS, &self.operators)?;
        let partition = frame(ANSWER_MAGIC, &body, MAX_ANSWER)?;
        if Answer::read(&partition)? != *self {
            return Err(ProvisionError::Layout);
        }
        Ok(partition)
    }

    /// Checks the answer against the request and the keys `nl-people`
    /// made, at `now` (seconds): the code; the issuer root as pinned; the
    /// server leaf for the made server key, signed by the issuer root for
    /// `people.<issuer>` and not valid for the issuer's own name; the People
    /// root as pinned; the intermediate for the made key under it; each
    /// valid now and for at most 400 days; and the operator list, this
    /// cluster's and unexpired.
    ///
    /// # Errors
    ///
    /// See [`ProvisionError`].
    pub fn check(
        &self,
        request: &Request,
        made: &Made,
        now: u64,
    ) -> Result<Checked, ProvisionError> {
        use answer_tag as t;
        if self.code != request.code {
            return Err(ProvisionError::Code);
        }
        let block = made.block(&request.code)?;
        check_root(&self.issuer_root, &request.issuer_root, t::ISSUER_ROOT)?;
        check_server_leaf(
            &self.server,
            &self.issuer_root,
            &block.server,
            &super::server_name(&request.issuer),
            now,
            t::SERVER,
        )?;
        if valid_for(&self.server, &request.issuer) {
            return Err(ProvisionError::Certificate(t::SERVER));
        }
        check_root(&self.people_root, &request.people_root, t::PEOPLE_ROOT)?;
        check_dates(&self.intermediate, now, t::INTERMEDIATE)?;
        let ca = CaKey::new(
            &request.people_root,
            &self.people_root,
            &self.intermediate,
            &made.intermediate,
        )
        .map_err(|e| match e {
            CaError::Root => ProvisionError::Certificate(t::PEOPLE_ROOT),
            _ => ProvisionError::Certificate(t::INTERMEDIATE),
        })?;
        let roster = Roster::first(
            &request.cluster(),
            &self.operators,
            now.saturating_mul(1000),
        )
        .map_err(|_| ProvisionError::Field(t::OPERATORS))?;
        Ok(Checked { ca, roster })
    }
}

/// Whether `der` would pass as a certificate for `name`: what a leaf for
/// `nl-people` must never do for the issuer's own name.
fn valid_for(der: &[u8], name: &str) -> bool {
    let leaf = CertificateDer::from(der);
    let (Ok(ee), Ok(server)) = (EndEntityCert::try_from(&leaf), ServerName::try_from(name)) else {
        return false;
    };
    ee.verify_is_valid_for_subject_name(&server).is_ok()
}

#[cfg(test)]
pub(crate) mod tests;
