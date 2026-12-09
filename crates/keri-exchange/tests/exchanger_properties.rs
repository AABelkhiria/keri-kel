//! Signatures offered apart, in any order, are counted as the escrow's lifetime allows.

mod support;

use keri_exchange::{ExchangeEscrowStore, Exchanger};
use keri_kel::Kevery;
use keri_protocol::stream::Message;
use proptest::prelude::*;
use support::{Failure, at, scenario};

#[derive(Clone, Copy, Debug)]
enum Step {
    /// Offer the message with the signature of the key at this index.
    Offer(usize),
    /// Offer it with a signature that does not verify.
    Forged,
    /// Process the escrow this many seconds later.
    Escrows(u64),
}

fn steps() -> impl Strategy<Value = Vec<Step>> {
    let step = prop_oneof![
        (0_usize..2).prop_map(Step::Offer),
        Just(Step::Forged),
        (0_u64..8).prop_map(Step::Escrows),
    ];
    proptest::collection::vec(step, 0..24)
}

/// What must wait: since when, and which keys' signatures were offered.
#[derive(Clone, Copy, Debug)]
struct Waiting {
    since: u64,
    offered: [bool; 2],
}

fn run(steps: &[Step]) -> Result<(), Failure> {
    let scenario = scenario("signatures_arrive_apart")?;
    let mut logs: Kevery = Kevery::new();
    logs.process(&scenario.step("inception")?, &at(0)?)?;
    let offers = [scenario.step("first_signature")?, scenario.step("second_signature")?];
    let text = scenario
        .steps
        .iter()
        .find(|step| step.name == "first_signature")
        .map(|step| step.message.clone())
        .ok_or("no step")?;
    let position = text.len().checked_sub(40).ok_or("a short message")?;
    let (head, tail) = text.split_at(position);
    let (old, rest) = tail.split_at(1);
    let forged = Message::from_bytes(format!("{head}{}{rest}", if old == "A" { "B" } else { "A" }).as_bytes())?;

    let mut exchanger: Exchanger = Exchanger::new();
    let (mut now, mut waiting, mut saved) = (0_u64, None::<Waiting>, false);
    for step in steps {
        match *step {
            Step::Offer(index) => {
                let offer = offers.get(index).ok_or("no such offer")?;
                exchanger.process(&logs, offer, &at(now)?)?;
                let entry = waiting.get_or_insert(Waiting {
                    since: now,
                    offered: [false; 2],
                });
                if let Some(offered) = entry.offered.get_mut(index) {
                    *offered = true;
                }
            }
            Step::Forged => {
                exchanger.process(&logs, &forged, &at(now)?)?;
                waiting.get_or_insert(Waiting {
                    since: now,
                    offered: [false; 2],
                });
            }
            Step::Escrows(later) => {
                now = now.saturating_add(later);
                exchanger.process_escrows(&logs, &at(now)?)?;
                if let Some(held) = waiting {
                    if now.saturating_sub(held.since) > 10 {
                        waiting = None;
                    } else if held.offered == [true; 2] {
                        waiting = None;
                        saved = true;
                    }
                }
            }
        }
        assert_eq!(exchanger.store().exchanges().count() == 1, saved, "{steps:?}");
        assert_eq!(
            exchanger.store().escrowed_exchanges()?.len() == 1,
            waiting.is_some(),
            "{steps:?}"
        );
    }
    Ok(())
}

proptest! {
    #[test]
    fn a_message_is_kept_once_both_signatures_wait_together(steps in steps()) {
        prop_assert!(run(&steps).is_ok());
    }
}
