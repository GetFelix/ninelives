#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::os::fd::AsFd as _;

use rustix::net::{RecvFlags, SendFlags, recv, send};

use super::*;

/// Answers the third time, and says what it was asked.
struct Third {
    asked: Vec<(Vec<u8>, [u8; ID])>,
    never: bool,
}

impl Links for Third {
    async fn ask(&mut self, record: Vec<u8>, id: [u8; ID]) -> Result<Vec<u8>> {
        self.asked.push((record, id));
        match self.asked.len() % 3 {
            0 if !self.never => Ok(b"sealed".to_vec()),
            _ => bail!("nl-links did not answer"),
        }
    }
}

/// A step that asks each of `asks`, and the answers.
async fn step(links: &mut Third, asks: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let (ours, theirs) = ends().unwrap();
    // A thread of its own: tokio's clock stands still for one of its own.
    let step = std::thread::spawn(move || {
        let mut answers = Vec::new();
        for ask in asks {
            send(theirs.as_fd(), &ask, SendFlags::empty()).unwrap();
            let mut answer = vec![0; MAX_MESSAGE];
            let (_, n) = recv(theirs.as_fd(), answer.as_mut_slice(), RecvFlags::empty()).unwrap();
            answer.truncate(n);
            answers.push(answer);
        }
        answers
    });
    let front = |asked: &[u8]| Some([b"s1:", asked].concat());
    pass(ours, links, front).await.unwrap();
    step.join().unwrap()
}

#[tokio::test(start_paused = true)]
async fn an_ask_is_tried_again_and_its_answer_goes_back_as_it_came() {
    let mut links = Third {
        asked: Vec::new(),
        never: false,
    };
    let answers = step(&mut links, vec![vec![7; 40], vec![8; 40]]).await;
    let sealed = [&[SEALED], &b"sealed"[..]].concat();
    assert_eq!(answers, [sealed.clone(), sealed]);
    let asked = |n: u8| ([b"s1:", &[n; 40][..]].concat(), [n; ID]);
    let asked = [asked(7), asked(7), asked(7), asked(8), asked(8), asked(8)];
    assert_eq!(links.asked, asked);
}

#[tokio::test(start_paused = true)]
async fn a_step_hears_why_there_is_no_answer() {
    let mut links = Third {
        asked: Vec::new(),
        never: true,
    };
    let answers = step(&mut links, vec![vec![7; 40], vec![7; 3]]).await;
    let none = |why: &str| [&[NONE], why.as_bytes()].concat();
    assert_eq!(answers[0], none("nl-links did not answer"));
    assert_eq!(answers[1], none("the step's ask doesn't read"));
    assert_eq!(links.asked.len(), 6);
}
