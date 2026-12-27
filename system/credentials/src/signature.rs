//! A signature as a record has it. Whether to believe it is the other half's
//! to say, `cert`, which needs the crypto library.

use crate::codec::{In, Out, Unreadable};

/// The longest certificate and signature.
const MAX_CERT: usize = 4 << 10;
const MAX_SIGNATURE: usize = 80;

/// A signature with the certificates that say whose it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// The signer's own first, as DER.
    pub(crate) chain: Vec<Vec<u8>>,
    pub(crate) signature: Vec<u8>,
}

impl Signature {
    pub(crate) fn write(&self, out: &mut Out) {
        crate::target::count(out, self.chain.len());
        for cert in &self.chain {
            out.bytes(cert);
        }
        out.bytes(&self.signature);
    }

    pub(crate) fn read(from: &mut In<'_>) -> Result<Signature, Unreadable> {
        let most = |bytes: &[u8], max: usize| match bytes.len() <= max {
            true => Ok(bytes.to_vec()),
            false => Err(Unreadable),
        };
        Ok(Signature {
            chain: from.list((1, 3), |from| most(from.bytes()?, MAX_CERT))?,
            signature: most(from.bytes()?, MAX_SIGNATURE)?,
        })
    }
}
