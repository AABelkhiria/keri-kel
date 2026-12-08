//! Replays keripy's log-processing scenarios through the port and compares what both hold.
//!
//! The fixtures under `fixtures/kevery-keripy`, `fixtures/delegation-keripy` and
//! `fixtures/out-of-order-keripy`, `fixtures/recovery-keripy` and
//! `fixtures/delegated-recovery-keripy`, `fixtures/validator-receipts-keripy` and
//! `fixtures/key-state-notices-keripy`, `fixtures/endpoints-keripy`, `fixtures/observations-keripy`
//! and `fixtures/queries-keripy` share one shape:
//! each step is a message, the outcome the port must reach, and a snapshot of what keripy held
//! after processing it and its escrows.

use std::error::Error;

use keri_cesr::crypto::signature::IndexedSignature;
use keri_cesr::sequence::SequenceNumber;
use keri_kel::{
    Answer, Answered, Escrow, EscrowLifetimes, EscrowStore, KelError, KeptReply, Kevery, NoticeTrust, Origin,
    Processed, ReplyProof,
};
use keri_protocol::attachment::{AttachmentFraming, SealSourceCouple};
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::prefix::IdentifierPrefix;
use keri_protocol::said::Said;
use keri_protocol::stream::Message;
use serde::Deserialize;

pub(crate) const REFERENCE_SHA: &str = "4ce4cc79e06653f77342be1bf604086b89b1f090";

#[derive(Debug, Deserialize)]
pub(crate) struct Scenario {
    pub(crate) name: String,
    pub(crate) note: String,
    pub(crate) steps: Vec<Step>,
    /// keripy's strict trust policy for key state notices, when the scenario applies it.
    #[serde(default)]
    pub(crate) trust: Option<Trust>,
    /// The prefixes keripy took for its own.
    #[serde(default)]
    pub(crate) owned: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct Trust {
    pub(crate) watchers: Vec<String>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub(crate) struct EndRoleSnapshot {
    pub(crate) controller: String,
    pub(crate) role: String,
    pub(crate) endpoint: String,
    pub(crate) allowed: bool,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub(crate) struct LocationSnapshot {
    pub(crate) endpoint: String,
    pub(crate) scheme: String,
    pub(crate) url: String,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub(crate) struct ObservationSnapshot {
    pub(crate) controller: String,
    pub(crate) watcher: String,
    pub(crate) observed: String,
    pub(crate) enabled: bool,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub(crate) struct NoticeSnapshot {
    pub(crate) identifier: String,
    pub(crate) source: String,
    pub(crate) state_json: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct Step {
    pub(crate) label: String,
    #[serde(default)]
    pub(crate) raw: String,
    #[serde(default)]
    pub(crate) raw_hex: String,
    #[serde(default)]
    pub(crate) rust_outcome: String,
    /// `local` when the message was offered as one the process made.
    #[serde(default)]
    pub(crate) origin: Option<String>,
    #[serde(default)]
    pub(crate) keripy: KeripyOutcome,
    /// A delegation the delegator approves in place of a message.
    #[serde(default)]
    pub(crate) approve: Option<Approval>,
    /// Seconds keripy's clock moves forward in place of a message, and the time it then shows.
    #[serde(default)]
    pub(crate) advance_seconds: Option<u64>,
    #[serde(default)]
    pub(crate) now: Option<String>,
    pub(crate) after: Snapshot,
}

#[derive(Debug, Deserialize)]
pub(crate) struct Approval {
    pub(crate) identifier: String,
    pub(crate) sequence_number: u128,
    pub(crate) said: String,
    pub(crate) source: Delegation,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct KeripyOutcome {
    pub(crate) raised: Option<String>,
    #[serde(default)]
    pub(crate) message: Option<String>,
    /// The answers keripy gave to a query.
    #[serde(default)]
    pub(crate) answers: Vec<AnswerSnapshot>,
}

/// An answer keripy cued, as the fixtures record it.
#[derive(Debug, Deserialize)]
pub(crate) struct AnswerSnapshot {
    pub(crate) kind: String,
    #[serde(default)]
    pub(crate) identifier: Option<String>,
    #[serde(default)]
    pub(crate) messages_hex: Vec<String>,
    #[serde(default)]
    pub(crate) state_json: Option<String>,
}

/// An answer reduced to what both sides can be compared on: the replayed messages' exact bytes, in
/// hexadecimal, a key state's JSON, or a mailbox's identifier.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Compared {
    Replay(Vec<String>),
    KeyState(String),
    Mailbox(String),
}

impl AnswerSnapshot {
    fn compared(&self) -> Result<Compared, Box<dyn Error>> {
        match self.kind.as_str() {
            "replay" => {
                for hex in &self.messages_hex {
                    // Each is a whole message, as the parser reads it back.
                    Message::from_bytes(&decode_hex(hex)?)?;
                }
                Ok(Compared::Replay(self.messages_hex.clone()))
            }
            "key_state" => Ok(Compared::KeyState(self.state_json.clone().ok_or("no state")?)),
            _ => Ok(Compared::Mailbox(self.identifier.clone().ok_or("no identifier")?)),
        }
    }
}

fn ours(answered: &Answered) -> Result<Compared, Box<dyn Error>> {
    Ok(match answered.answer() {
        Answer::Replay { events, delegator, .. } => Compared::Replay(
            events
                .iter()
                .chain(delegator)
                .map(|logged| -> Result<String, Box<dyn Error>> { Ok(encode_hex(&logged.replay()?)) })
                .collect::<Result<_, _>>()?,
        ),
        Answer::KeyState(state) => Compared::KeyState(String::from_utf8(state.to_sad()?.to_json_bytes()?)?),
        Answer::Mailbox { identifier, .. } => Compared::Mailbox(identifier.qb64()?),
        _ => return Err("unknown answer".into()),
    })
}

#[derive(Debug, Deserialize)]
pub(crate) struct Snapshot {
    pub(crate) states: Vec<IdentifierSnapshot>,
    pub(crate) escrowed_events: usize,
    pub(crate) waiting_receipts: usize,
    #[serde(default)]
    pub(crate) key_state_notices: Vec<NoticeSnapshot>,
    #[serde(default)]
    pub(crate) escrowed_replies: usize,
    #[serde(default)]
    pub(crate) end_roles: Vec<EndRoleSnapshot>,
    #[serde(default)]
    pub(crate) locations: Vec<LocationSnapshot>,
    #[serde(default)]
    pub(crate) observations: Vec<ObservationSnapshot>,
    #[serde(default)]
    pub(crate) oobis: Vec<String>,
    /// Answers to queries escrowed earlier, given in the escrow pass.
    #[serde(default)]
    pub(crate) answered: Vec<AnswerSnapshot>,
    #[serde(default)]
    pub(crate) escrowed_queries: usize,
    /// Every event keripy ever set aside as a misfit; it never removes one.
    #[serde(default)]
    pub(crate) misfits: Vec<MisfitSnapshot>,
    /// The events waiting for a delegator controlled here to approve them.
    #[serde(default)]
    pub(crate) delegables: Vec<MisfitSnapshot>,
}

#[derive(Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct MisfitSnapshot {
    pub(crate) identifier: String,
    pub(crate) sequence_number: u128,
    pub(crate) said: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct IdentifierSnapshot {
    pub(crate) identifier: String,
    pub(crate) state_json: Option<String>,
    pub(crate) events: Vec<EventSnapshot>,
    /// The SAIDs of events recovery rotations superseded, sorted.
    #[serde(default)]
    pub(crate) superseded: Vec<String>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub(crate) struct EventSnapshot {
    pub(crate) sequence_number: u128,
    pub(crate) said: String,
    pub(crate) signatures: Vec<String>,
    pub(crate) witness_signatures: Vec<String>,
    pub(crate) receipts: Vec<String>,
    /// Validator receipts: validator, its event's sequence number and SAID, and signature, as qb64
    /// text, sorted.
    #[serde(default)]
    pub(crate) validator_receipts: Vec<String>,
    /// The delegating event stored with a delegated event.
    #[serde(default)]
    pub(crate) delegation: Option<Delegation>,
    /// keripy's `fullyWitnessed`, recorded where the scenario owns prefixes.
    #[serde(default)]
    pub(crate) fully_witnessed: Option<bool>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub(crate) struct Delegation {
    pub(crate) sequence_number: u128,
    pub(crate) said: String,
}

fn encode_hex(bytes: &[u8]) -> String {
    use core::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}

pub(crate) fn decode_hex(input: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    if !input.len().is_multiple_of(2) {
        return Err("odd-length hexadecimal fixture field".into());
    }
    (0..input.len())
        .step_by(2)
        .map(|index| {
            input
                .get(index..index + 2)
                .ok_or_else(|| Box::<dyn Error>::from("hexadecimal fixture slice out of range"))
                .and_then(|pair| u8::from_str_radix(pair, 16).map_err(Into::into))
        })
        .collect()
}

pub(crate) fn outcome_matches(result: &Result<Processed, KelError>, expected: &str) -> bool {
    match expected {
        "Accepted" => matches!(result, Ok(Processed::Accepted)),
        "Duplicate" => matches!(result, Ok(Processed::Duplicate)),
        "Receipted" => matches!(result, Ok(Processed::Receipted)),
        "Escrowed:PartiallySigned" => matches!(result, Ok(Processed::Escrowed(Escrow::PartiallySigned))),
        "Escrowed:PartiallyWitnessed" => matches!(result, Ok(Processed::Escrowed(Escrow::PartiallyWitnessed))),
        "Escrowed:PartiallyDelegated" => matches!(result, Ok(Processed::Escrowed(Escrow::PartiallyDelegated))),
        "Escrowed:OutOfOrder" => matches!(result, Ok(Processed::Escrowed(Escrow::OutOfOrder))),
        "Escrowed:LikelyDuplicitous" => matches!(result, Ok(Processed::Escrowed(Escrow::LikelyDuplicitous))),
        "Escrowed:Misfit" => matches!(result, Ok(Processed::Escrowed(Escrow::Misfit))),
        "Escrowed:Delegable" => matches!(result, Ok(Processed::Escrowed(Escrow::Delegable))),
        "Escrowed:UnverifiedTransferableReceipt" => {
            matches!(result, Ok(Processed::Escrowed(Escrow::UnverifiedTransferableReceipt)))
        }
        "ReceiptorEventMismatch" => matches!(result, Err(KelError::ReceiptorEventMismatch)),
        "ReceiptorEventHasNoKeys" => matches!(result, Err(KelError::ReceiptorEventHasNoKeys)),
        "ReceiptSignatureIndexOutOfRange" => matches!(result, Err(KelError::ReceiptSignatureIndexOutOfRange)),
        "Escrowed:UnverifiedReceipt" => matches!(result, Ok(Processed::Escrowed(Escrow::UnverifiedReceipt))),
        "StaleReceipt" => matches!(result, Err(KelError::StaleReceipt)),
        "PriorMismatch" => matches!(result, Err(KelError::PriorMismatch)),
        "SupersedingDelegationNotLater" => matches!(result, Err(KelError::SupersedingDelegationNotLater)),
        "KeyStateAccepted" => matches!(result, Ok(Processed::KeyStateAccepted)),
        "EndRoleAccepted" => matches!(result, Ok(Processed::EndRoleAccepted)),
        "LocationAccepted" => matches!(result, Ok(Processed::LocationAccepted)),
        "ObservationAccepted" => matches!(result, Ok(Processed::ObservationAccepted)),
        "Answered" => matches!(result, Ok(Processed::Answered)),
        "Escrowed:QueryNotFound" => matches!(result, Ok(Processed::Escrowed(Escrow::QueryNotFound))),
        "QueryUnanswerable" => matches!(result, Err(KelError::QueryUnanswerable)),
        "InvalidReply" => matches!(result, Err(KelError::Reply { .. })),
        "Escrowed:UnverifiedReply" => matches!(result, Ok(Processed::Escrowed(Escrow::UnverifiedReply))),
        "UnverifiedReply" => matches!(result, Err(KelError::UnverifiedReply)),
        "StaleKeyState" => matches!(result, Err(KelError::StaleKeyState)),
        "KeyStateMismatch" => matches!(result, Err(KelError::KeyStateMismatch)),
        "UntrustedKeyStateSource" => matches!(result, Err(KelError::UntrustedKeyStateSource)),
        "UndelegatedRotation" => matches!(result, Err(KelError::UndelegatedRotation)),
        "DelegationForbidden" => matches!(result, Err(KelError::DelegationForbidden)),
        "DelegationSourceAtInception" => matches!(result, Err(KelError::DelegationSourceAtInception)),
        _ => false,
    }
}

fn texts<T>(items: &[T], text: impl Fn(&T) -> Result<String, Box<dyn Error>>) -> Result<Vec<String>, Box<dyn Error>> {
    let mut texts = items.iter().map(text).collect::<Result<Vec<_>, _>>()?;
    texts.sort();
    Ok(texts)
}

/// What the port holds for one identifier, in the fixtures' vocabulary.
pub(crate) fn held(kevery: &Kevery, identifier: &str) -> Result<(Option<String>, Vec<EventSnapshot>), Box<dyn Error>> {
    let prefix = IdentifierPrefix::from_qb64(identifier)?;
    let Some(kever) = kevery.kever(&prefix)? else {
        return Ok((None, Vec::new()));
    };
    let state = String::from_utf8(kever.state()?.to_sad()?.to_json_bytes()?)?;
    let mut events = Vec::new();
    for sequence_number in 0..=kever.sequence_number() {
        let Some(logged) = kevery.logged(&prefix, sequence_number)? else {
            continue;
        };
        let indexed = |signature: &IndexedSignature| -> Result<String, Box<dyn Error>> { Ok(signature.qb64()?) };
        let delegation = match logged.delegation() {
            Some(couple) => Some(Delegation {
                sequence_number: couple.sequence_number().value(),
                said: couple.said().qb64()?,
            }),
            None => None,
        };
        events.push(EventSnapshot {
            sequence_number,
            said: logged.event().said().unwrap_or_default().to_owned(),
            signatures: texts(logged.signatures(), indexed)?,
            witness_signatures: texts(logged.witness_signatures(), indexed)?,
            receipts: texts(logged.receipts(), |couple| {
                Ok(format!("{}{}", couple.verifier().qb64()?, couple.signature().qb64()?))
            })?,
            validator_receipts: texts(logged.validator_receipts(), |receipt| {
                Ok(format!(
                    "{}{}{}{}",
                    receipt.validator().qb64()?,
                    SequenceNumber::new(receipt.sequence_number()).qb64()?,
                    receipt.said().qb64()?,
                    receipt.signature().qb64()?
                ))
            })?,
            delegation,
            fully_witnessed: None,
        });
    }
    Ok((Some(state), events))
}

/// Checks the misfits held and returns how many. keripy counts misfits apart and keeps one after
/// its event is accepted; the port keeps a misfit among the escrowed events until then.
fn compare_misfits(kevery: &Kevery, expected: &Snapshot, context: &str) -> Result<usize, Box<dyn Error>> {
    let mut misfits = Vec::new();
    for (identifier, said, escrowed) in kevery.store().escrowed_for(Escrow::Misfit)? {
        misfits.push(MisfitSnapshot {
            identifier,
            sequence_number: escrowed.sequence_number(),
            said,
        });
    }
    misfits.sort();
    let mut waiting = Vec::new();
    for misfit in &expected.misfits {
        let prefix = IdentifierPrefix::from_qb64(&misfit.identifier)?;
        let accepted = kevery
            .logged(&prefix, misfit.sequence_number)?
            .is_some_and(|logged| logged.event().said() == Some(misfit.said.as_str()));
        if !accepted {
            waiting.push(misfit);
        }
    }
    assert_eq!(misfits.iter().collect::<Vec<_>>(), waiting, "{context}: misfits");
    Ok(misfits.len())
}

/// Checks the events waiting for approval and returns how many; keripy counts them apart.
fn compare_delegables(kevery: &Kevery, expected: &Snapshot, context: &str) -> Result<usize, Box<dyn Error>> {
    let mut delegables = Vec::new();
    for (identifier, said, escrowed) in kevery.store().escrowed_for(Escrow::Delegable)? {
        delegables.push(MisfitSnapshot {
            identifier,
            sequence_number: escrowed.sequence_number(),
            said,
        });
    }
    delegables.sort();
    assert_eq!(delegables, expected.delegables, "{context}: delegables");
    Ok(delegables.len())
}

/// A reply kept carries the signatures that established it: every one verifies, a group's against
/// the keys of the event it names, and the reply reads back with them attached.
fn proven(kevery: &Kevery, kept: &KeptReply, context: &str) -> Result<(), Box<dyn Error>> {
    let raw = kept.reply().raw();
    let proof = kept
        .proof()
        .ok_or_else(|| format!("{context}: a reply kept without its signatures"))?;
    let signed = kept.signed(AttachmentFraming::Plain)?.ok_or("no message")?;
    let pipelined = kept.signed(AttachmentFraming::Pipelined)?.ok_or("no message")?;
    assert!(
        pipelined
            .get(raw.len()..)
            .is_some_and(|attached| attached.starts_with(b"-V")),
        "{context}"
    );
    let message = Message::from_bytes(&signed)?;
    let framed = Message::from_bytes(&pipelined)?;
    assert_eq!(
        framed.attachments().receipt_couples(),
        message.attachments().receipt_couples(),
        "{context}"
    );
    assert_eq!(
        framed.attachments().transferable_signature_groups(),
        message.attachments().transferable_signature_groups(),
        "{context}"
    );
    assert_eq!(message.event().raw(), raw, "{context}: the reply as kept");
    let attachments = message.attachments();
    match proof {
        ReplyProof::Couple(couple) => {
            assert_eq!(kept.signed_at(), None, "{context}");
            couple.verifier().verify(couple.signature().raw(), raw)?;
            assert_eq!(attachments.receipt_couples(), [(**couple).clone()], "{context}");
            assert!(attachments.transferable_signature_groups().is_empty(), "{context}");
        }
        ReplyProof::Group(group) => {
            assert_eq!(kept.signed_at(), Some(group.sequence_number()), "{context}");
            let logged = kevery
                .logged(group.signer(), group.sequence_number())?
                .ok_or("no establishment event")?;
            assert_eq!(logged.event().said(), Some(group.said().qb64()?.as_str()), "{context}");
            let keys = logged.event().verification_keys()?;
            assert!(!group.signatures().is_empty(), "{context}: no signature kept");
            for signature in group.signatures() {
                let key = keys.get(usize::try_from(signature.index())?).ok_or("no such key")?;
                key.verify(signature.raw(), raw)?;
            }
            let [attached] = attachments.transferable_signature_groups() else {
                return Err(format!("{context}: one group is attached").into());
            };
            assert_eq!(attached.identifier(), group.signer(), "{context}");
            assert_eq!(attached.signatures(), group.signatures(), "{context}");
            assert!(attachments.receipt_couples().is_empty(), "{context}");
        }
    }
    Ok(())
}

/// Every reply kept about the identifiers of `expected` carries its signatures.
fn compare_proofs(kevery: &Kevery, expected: &Snapshot, context: &str) -> Result<(), Box<dyn Error>> {
    for identifier in &expected.states {
        let prefix = IdentifierPrefix::from_qb64(&identifier.identifier)?;
        for (_, notice) in kevery.key_state_notices(&prefix)? {
            proven(kevery, notice.kept(), context)?;
        }
        for (_, _, record) in kevery.end_roles(&prefix)? {
            proven(kevery, record.kept(), context)?;
        }
        for (_, record) in kevery.locations(&prefix)? {
            proven(kevery, record.kept(), context)?;
        }
        for (_, _, record) in kevery.observations(&prefix)? {
            proven(kevery, record.kept(), context)?;
        }
    }
    Ok(())
}

pub(crate) fn compare(kevery: &Kevery, expected: &Snapshot, context: &str) -> Result<(), Box<dyn Error>> {
    compare_proofs(kevery, expected, context)?;
    let misfits = compare_misfits(kevery, expected, context)? + compare_delegables(kevery, expected, context)?;
    assert_eq!(
        kevery.escrowed_event_count()? - misfits,
        expected.escrowed_events,
        "{context}: escrowed events"
    );
    assert_eq!(
        kevery.waiting_receipt_count()?,
        expected.waiting_receipts,
        "{context}: waiting receipts"
    );
    assert_eq!(
        kevery.escrowed_reply_count()?,
        expected.escrowed_replies,
        "{context}: escrowed replies"
    );
    assert_eq!(
        kevery.escrowed_query_count()?,
        expected.escrowed_queries,
        "{context}: escrowed queries"
    );
    let mut notices = Vec::new();
    for identifier in &expected.states {
        let prefix = IdentifierPrefix::from_qb64(&identifier.identifier)?;
        for (source, notice) in kevery.key_state_notices(&prefix)? {
            notices.push(NoticeSnapshot {
                identifier: identifier.identifier.clone(),
                source: source.qb64()?,
                state_json: String::from_utf8(notice.state().to_sad()?.to_json_bytes()?)?,
            });
        }
    }
    notices.sort_by(|left, right| (&left.identifier, &left.source).cmp(&(&right.identifier, &right.source)));
    assert_eq!(notices, expected.key_state_notices, "{context}: key state notices");
    let mut end_roles = Vec::new();
    let mut locations = Vec::new();
    for identifier in &expected.states {
        let prefix = IdentifierPrefix::from_qb64(&identifier.identifier)?;
        for (role, endpoint, record) in kevery.end_roles(&prefix)? {
            end_roles.push(EndRoleSnapshot {
                controller: identifier.identifier.clone(),
                role: role.as_str().to_owned(),
                endpoint: endpoint.qb64()?,
                allowed: record.allowed(),
            });
        }
        for (scheme, record) in kevery.locations(&prefix)? {
            locations.push(LocationSnapshot {
                endpoint: identifier.identifier.clone(),
                scheme: scheme.as_str().to_owned(),
                url: record.url().to_owned(),
            });
        }
    }
    end_roles.sort_by(|left, right| {
        (&left.controller, &left.role, &left.endpoint).cmp(&(&right.controller, &right.role, &right.endpoint))
    });
    locations.sort_by(|left, right| (&left.endpoint, &left.scheme).cmp(&(&right.endpoint, &right.scheme)));
    assert_eq!(end_roles, expected.end_roles, "{context}: end roles");
    assert_eq!(locations, expected.locations, "{context}: locations");
    let mut observations = Vec::new();
    for identifier in &expected.states {
        let watcher = IdentifierPrefix::from_qb64(&identifier.identifier)?;
        for (controller, observed, record) in kevery.observations(&watcher)? {
            observations.push(ObservationSnapshot {
                controller: controller.qb64()?,
                watcher: identifier.identifier.clone(),
                observed: observed.qb64()?,
                enabled: record.enabled(),
            });
        }
    }
    observations.sort_by(|left, right| {
        (&left.controller, &left.watcher, &left.observed).cmp(&(&right.controller, &right.watcher, &right.observed))
    });
    assert_eq!(observations, expected.observations, "{context}: observations");
    let mut oobis = kevery.oobis()?;
    oobis.sort();
    assert_eq!(oobis, expected.oobis, "{context}: queued OOBIs");
    for identifier in &expected.states {
        let (state, mut events) = held(kevery, &identifier.identifier)?;
        let prefix = IdentifierPrefix::from_qb64(&identifier.identifier)?;
        for (event, recorded) in events.iter_mut().zip(&identifier.events) {
            if recorded.fully_witnessed.is_some() {
                event.fully_witnessed = Some(kevery.fully_witnessed(&prefix, event.sequence_number)?);
            }
        }
        assert_eq!(state, identifier.state_json, "{context}: key state");
        assert_eq!(events, identifier.events, "{context}: accepted events");
        let mut superseded: Vec<String> = kevery
            .superseded(&prefix)?
            .iter()
            .map(|logged| logged.event().said().unwrap_or_default().to_owned())
            .collect();
        superseded.sort();
        assert_eq!(superseded, identifier.superseded, "{context}: superseded events");
    }
    Ok(())
}

/// Offers one step's message, then processes escrows, as the generator did.
pub(crate) fn offer(
    kevery: &mut Kevery,
    step: &Step,
    now: &Timestamp,
) -> Result<Result<Processed, KelError>, Box<dyn Error>> {
    let raw = decode_hex(&step.raw_hex)?;
    assert_eq!(raw, step.raw.as_bytes(), "step {} raw and raw_hex disagree", step.label);
    let message = Message::from_bytes(&raw)?;
    let origin = match step.origin.as_deref() {
        Some("local") => Origin::Local,
        None => Origin::Remote,
        Some(other) => return Err(format!("unknown origin {other}").into()),
    };
    let result = kevery.process_from(&message, origin, now);
    kevery.process_escrows(now)?;
    Ok(result)
}

/// A step that is no message: the delegator approves a delegation, or the clock moves. What
/// outlived its escrow is then dropped and escrows are processed, as keripy's processors do.
fn unprompted(kevery: &mut Kevery, step: &Step, now: &mut Timestamp) -> Result<(), Box<dyn Error>> {
    if let Some(approval) = &step.approve {
        kevery.approve_delegation(
            &IdentifierPrefix::from_qb64(&approval.identifier)?,
            approval.sequence_number,
            &Said::from_qb64(&approval.said)?,
            SealSourceCouple::new(
                SequenceNumber::new(approval.source.sequence_number),
                Said::from_qb64(&approval.source.said)?,
            ),
        )?;
    }
    if step.advance_seconds.is_some() {
        *now = Timestamp::parse(step.now.as_deref().ok_or("a clock step without its time")?)?;
    }
    kevery.expire_escrows_after(now, &EscrowLifetimes::keripy())?;
    kevery.process_escrows(now)?;
    Ok(())
}

/// An empty set of logs, applying the scenario's trust policy and owned prefixes.
pub(crate) fn kevery_for(scenario: &Scenario) -> Result<Kevery, Box<dyn Error>> {
    let owned = scenario
        .owned
        .iter()
        .map(|prefix| IdentifierPrefix::from_qb64(prefix))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(match &scenario.trust {
        None => Kevery::new(),
        Some(trust) => Kevery::new().trusting(NoticeTrust::Watchers(
            trust
                .watchers
                .iter()
                .map(|watcher| IdentifierPrefix::from_qb64(watcher))
                .collect::<Result<_, _>>()?,
        )),
    }
    .owning(owned))
}

/// Replays every scenario from an empty set of logs, checking each step's outcome and what is
/// held after it, and returns how many steps were replayed. `between` runs after each step, before
/// the check: it may hand the logs on, or return them as they are.
pub(crate) fn replay(
    scenarios: &[Scenario],
    now: &Timestamp,
    between: impl Fn(Kevery) -> Kevery,
) -> Result<usize, Box<dyn Error>> {
    let mut steps = 0;
    for scenario in scenarios {
        assert_ne!(scenario.note, "");
        let mut kevery = kevery_for(scenario)?;
        let mut now = now.clone();
        for step in &scenario.steps {
            steps += 1;
            let context = format!("{}/{}", scenario.name, step.label);
            if step.approve.is_some() || step.advance_seconds.is_some() {
                unprompted(&mut kevery, step, &mut now)?;
            } else {
                let result = offer(&mut kevery, step, &now)?;
                assert!(
                    outcome_matches(&result, &step.rust_outcome),
                    "{context}: expected {}, got {result:?} (keripy raised {:?}: {:?})",
                    step.rust_outcome,
                    step.keripy.raised,
                    step.keripy.message
                );
            }
            kevery.process_escrow_delegables(&now)?;
            let answers = kevery.take_answers().iter().map(ours).collect::<Result<Vec<_>, _>>()?;
            let expected = step
                .keripy
                .answers
                .iter()
                .chain(&step.after.answered)
                .map(AnswerSnapshot::compared)
                .collect::<Result<Vec<_>, _>>()?;
            assert_eq!(answers, expected, "{context}: answers");
            kevery = between(kevery);
            compare(&kevery, &step.after, &context)?;
        }
    }
    Ok(steps)
}
