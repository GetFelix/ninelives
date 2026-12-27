//! `nl-links` (docs/components/vm-images.md, "Signed links"): the one service
//! that holds the bucket's key. It runs on the storage machines, and gives
//! signed links that are good for fifteen minutes: to people, to upload an
//! image or delete one, and to compute machines, to read one or for a backup.
//!
//! - [`ask`]: who asks for what. A person asks through admission, whose
//!   decision says who it was and that they hold the grant; a machine on a
//!   stream that nothing but machines may write.
//! - [`records`]: what the workload `images` says of the image.
//! - [`answer`]: the links, sealed to the key in the request.
//! - [`steps`]: the same for a backup's step on a machine, by what the log says
//!   of the step (vm-backup.md, "Keys and credentials").
//! - [`felix`]: the streams, the records and the answers' stream.
//! - [`keys`]: the bucket and its key, and the images key, from the cluster's
//!   stored passwords and keys.
//! - [`config`]: what it is started with.
//!
//! It opens no connection to the bucket, keeps nothing, and has no state but
//! its keys. Each storage machine's answers every request, so one that is away
//! is not missed: who asked takes the first answer that comes.

#![deny(unsafe_code)]

pub mod answer;
pub mod ask;
pub mod config;
pub mod felix;
pub mod keys;
pub mod records;
pub mod steps;
