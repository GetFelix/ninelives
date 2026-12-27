//! Who asks for what.

use felixd_core::admission::{Decision, Outcome};
use nl_vm_backup::links::Who;
use nl_vm_images::library::body;
use nl_vm_images::library::controller::{DELETE_LINK, UPLOAD_LINKS};
use nl_vm_images::links::{Request, What};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ask {
    pub who: Who,
    pub request: Request,
}

impl Ask {
    /// What a decision of admission's asks for, if it is about links. Whoever
    /// is in it held the grant when it was made, up to two minutes ago.
    pub fn of_decision(payload: &[u8]) -> Option<Ask> {
        let decision = Decision::decode(payload).ok()?;
        let Outcome::Granted { kind, key, body } = decision.outcome else {
            return None;
        };
        let principal = decision.requester?;
        let (request, upload) = match kind.as_str() {
            UPLOAD_LINKS => (body::upload_links(&key, &body).ok()?, true),
            DELETE_LINK => (body::delete_link(&key, &body).ok()?, false),
            _ => return None,
        };
        let who = Who {
            principal,
            machine: false,
            upload,
            delete: !upload,
        };
        Some(Ask { who, request })
    }

    /// What a machine asks for: to read an image, and nothing else.
    pub fn of_machine(payload: &[u8]) -> Option<Ask> {
        let request = Request::decode(payload).ok()?;
        let who = Who {
            // It isn't said, since a read is no single machine's.
            principal: String::new(),
            machine: true,
            upload: false,
            delete: false,
        };
        (request.what == What::Read).then_some(Ask { who, request })
    }
}
