//! How a workload's state is written into a snapshot and read from one: in
//! postcard, cut into chunks, since felixd takes 4 MiB in one. All of it changes
//! with every report, so nothing would be saved by cutting it by key.

use serde::Serialize;
use serde::de::DeserializeOwned;

/// The size of a chunk.
const CHUNK: usize = 1 << 20;

/// Why a state couldn't be written or read.
pub type Error = postcard::Error;

/// The chunks of `state`, one at least.
pub fn write(state: &impl Serialize) -> Result<Vec<Vec<u8>>, Error> {
    let whole = postcard::to_stdvec(state)?;
    if whole.is_empty() {
        return Ok(vec![whole]);
    }
    Ok(whole.chunks(CHUNK).map(<[u8]>::to_vec).collect())
}

/// The state that the chunks hold, in the order they were written.
pub fn read<T: DeserializeOwned>(chunks: &[Vec<u8>]) -> Result<T, Error> {
    let whole = chunks.concat();
    let (state, rest) = postcard::take_from_bytes(&whole)?;
    match rest.is_empty() {
        true => Ok(state),
        false => Err(Error::DeserializeBadEncoding),
    }
}
