//! One registry: its events and those of its credentials.

use keri_cesr::crypto::signature::IndexedSignature;
use keri_cesr::crypto::verifier::VerificationKey;
use keri_kel::{KelError, Kevery};
use keri_protocol::attachment::SealSourceCouple;
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::prefix::{IdentifierPrefix, PrefixVerification};
use keri_protocol::said::{DEFAULT_SAID_LABEL, Said, SaidVerification};
use keri_protocol::serialization::{Sad, SadValue, SerializedEvent};
use keri_protocol::stream::Message;

use crate::error::TelError;
use crate::record::{Anchor, CredentialState, LoggedTelEvent, RegistryState};
use crate::store::TelStore;

/// The trait of a registry that takes no backers.
pub const NO_BACKERS: &str = "NB";
const VERSION: [u8; 2] = [1, 0];

/// The issuer's log, in which the events that anchor a registry's are looked up.
pub trait Logs {
    /// Returns an identifier's accepted event at `sequence_number`.
    ///
    /// # Errors
    ///
    /// Returns [`KelError`] when the log cannot be read.
    fn event(&self, identifier: &IdentifierPrefix, sequence_number: u128) -> Result<Option<SerializedEvent>, KelError>;
}

impl<S: keri_kel::Store> Logs for Kevery<S> {
    fn event(&self, identifier: &IdentifierPrefix, sequence_number: u128) -> Result<Option<SerializedEvent>, KelError> {
        Ok(self
            .logged(identifier, sequence_number)?
            .map(|logged| logged.event().clone()))
    }
}

/// The kind of a registry or credential event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TelKind {
    /// `vcp`, which creates a registry.
    RegistryInception,
    /// `vrt`, which changes a registry's backers.
    RegistryRotation,
    /// `iss`, which issues a credential.
    Issuance,
    /// `rev`, which revokes a credential.
    Revocation,
    /// `bis`, which issues a credential of a registry with backers.
    BackedIssuance,
    /// `brv`, which revokes a credential of a registry with backers.
    BackedRevocation,
}

impl TelKind {
    /// Returns the kind as events write it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RegistryInception => "vcp",
            Self::RegistryRotation => "vrt",
            Self::Issuance => "iss",
            Self::Revocation => "rev",
            Self::BackedIssuance => "bis",
            Self::BackedRevocation => "brv",
        }
    }

    /// Reads a kind as events write it.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "vcp" => Self::RegistryInception,
            "vrt" => Self::RegistryRotation,
            "iss" => Self::Issuance,
            "rev" => Self::Revocation,
            "bis" => Self::BackedIssuance,
            "brv" => Self::BackedRevocation,
            _ => return None,
        })
    }

    /// The labels of an event of this kind, in order.
    const fn labels(self) -> &'static [&'static str] {
        match self {
            Self::RegistryInception => &["v", "t", "d", "i", "ii", "s", "c", "bt", "b", "n"],
            Self::RegistryRotation => &["v", "t", "d", "i", "p", "s", "bt", "br", "ba"],
            Self::Issuance => &["v", "t", "d", "i", "s", "ri", "dt"],
            Self::Revocation => &["v", "t", "d", "i", "s", "ri", "p", "dt"],
            Self::BackedIssuance => &["v", "t", "d", "i", "ii", "s", "ra", "dt"],
            Self::BackedRevocation => &["v", "t", "d", "i", "s", "p", "ra", "dt"],
        }
    }
}

/// What an event accepted by [`Tever::update`] did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Accepted {
    /// The registry's backers changed.
    Rotated,
    /// A credential was issued.
    Issued,
    /// A credential was revoked.
    Revoked,
    /// A registry was created.
    Incepted,
}

/// An event offered, read and checked against what it says of itself.
pub(crate) struct Offered<'a> {
    pub(crate) event: &'a SerializedEvent,
    pub(crate) kind: TelKind,
    pub(crate) identifier: &'a str,
    number: &'a str,
    pub(crate) sequence_number: u128,
    pub(crate) said: &'a str,
    anchor: Option<SealSourceCouple>,
    pub(crate) signatures: &'a [IndexedSignature],
    /// Whether the event is of a registry of the caller's own, taken before its backers signed.
    pub(crate) own: bool,
}

impl<'a> Offered<'a> {
    fn read(message: &'a Message) -> Result<Self, TelError> {
        let attachments = message.attachments();
        let anchor = attachments.seal_source_couples().last().copied();
        Self::of(message.event(), anchor, attachments.witness_signatures())
    }

    /// The event with its anchoring couple and the backers' signatures.
    pub(crate) fn of(
        event: &'a SerializedEvent,
        anchor: Option<SealSourceCouple>,
        signatures: &'a [IndexedSignature],
    ) -> Result<Self, TelError> {
        let fields = event.sad();
        let found = text(fields, "t")?;
        let kind = TelKind::parse(found).ok_or_else(|| TelError::Kind {
            found: found.chars().take(16).collect(),
        })?;
        if !fields
            .entries()
            .map(|(label, _)| label)
            .eq(kind.labels().iter().copied())
        {
            return Err(TelError::event("labels are not those of the kind"));
        }
        let identifier = text(fields, "i")?;
        let said = text(fields, DEFAULT_SAID_LABEL)?;
        let digest = Said::from_qb64(said).map_err(TelError::event)?;
        if kind == TelKind::RegistryInception {
            // One digest, computed with `d` and `i` blanked, is written to both.
            let prefix = IdentifierPrefix::from_qb64(identifier).map_err(TelError::event)?;
            prefix
                .verify(fields, PrefixVerification::Strict)
                .map_err(TelError::event)?;
            if identifier != said {
                return Err(TelError::event("registry is not named by its inception's SAID"));
            }
        } else {
            digest
                .verify(fields, DEFAULT_SAID_LABEL, SaidVerification::strict())
                .map_err(TelError::event)?;
        }
        let number = text(fields, "s")?;
        Ok(Self {
            event,
            kind,
            identifier,
            number,
            sequence_number: hex(number)?,
            said,
            anchor,
            signatures,
            own: false,
        })
    }

    /// The registry the event is of.
    pub(crate) fn registry(&self) -> Result<&'a str, TelError> {
        match self.kind {
            TelKind::RegistryInception | TelKind::RegistryRotation => Ok(self.identifier),
            TelKind::Issuance | TelKind::Revocation => text(self.sad(), "ri"),
            TelKind::BackedIssuance | TelKind::BackedRevocation => Err(TelError::Unsupported {
                kind: self.kind.as_str(),
            }),
        }
    }

    fn sad(&self) -> &'a Sad {
        self.event.sad()
    }

    /// keripy's `verifyAnchor`: the issuer's event the couple names holds a seal of this one.
    fn anchored<L: Logs>(&self, logs: &L, issuer: &IdentifierPrefix) -> Result<Option<SealSourceCouple>, TelError> {
        let Some(couple) = &self.anchor else {
            return Ok(None);
        };
        let number = couple.sequence_number().value();
        let Some(anchoring) = logs.event(issuer, number).map_err(TelError::log)? else {
            return Ok(None);
        };
        let named = couple.said().qb64().map_err(TelError::encoding)?;
        if anchoring.said() != Some(named.as_str()) {
            return Ok(None);
        }
        let seals = anchoring
            .sad()
            .get("a")
            .and_then(SadValue::as_array)
            .unwrap_or_default();
        let sealed = seals.iter().any(|seal| match seal {
            SadValue::Map(seal) => {
                seal.get_text("i") == Some(self.identifier)
                    && seal.get_text("s") == Some(self.number)
                    && seal.get_text("d") == Some(self.said)
            }
            _ => false,
        });
        Ok(sealed.then_some(*couple))
    }

    /// The anchor, and the backers' signatures that verify, once there are `toad` of them.
    fn proven<L: Logs>(
        &self,
        logs: &L,
        issuer: &IdentifierPrefix,
        backers: &[IdentifierPrefix],
        toad: usize,
    ) -> Result<(SealSourceCouple, Vec<IndexedSignature>), TelError> {
        let signatures = verified(self.signatures, backers, self.event.raw());
        let anchor = self.anchored(logs, issuer)?.ok_or(TelError::MissingAnchor)?;
        if !self.own && signatures.len() < toad {
            return Err(TelError::MissingBackerSignatures {
                needed: toad,
                held: signatures.len(),
            });
        }
        Ok((anchor, signatures))
    }
}

fn text<'a>(sad: &'a Sad, label: &'static str) -> Result<&'a str, TelError> {
    sad.get_text(label)
        .ok_or_else(|| TelError::event(format!("no text at {label}")))
}

fn texts<'a>(sad: &'a Sad, label: &'static str) -> Result<Vec<&'a str>, TelError> {
    let values = sad.get(label).and_then(SadValue::as_array);
    let values = values.ok_or_else(|| TelError::event(format!("no list at {label}")))?;
    let texts = values.iter().map(SadValue::as_text).collect::<Option<Vec<_>>>();
    texts.ok_or_else(|| TelError::event(format!("not all text at {label}")))
}

/// A number as events write it: lowercase hex without leading zeros.
fn hex(text: &str) -> Result<u128, TelError> {
    let canonical = text == "0" || !text.starts_with('0');
    let digits = text
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if text.is_empty() || !canonical || !digits {
        return Err(TelError::event("number is not lowercase hex without leading zeros"));
    }
    u128::from_str_radix(text, 16).map_err(TelError::event)
}

fn backers(names: &[&str]) -> Result<Vec<IdentifierPrefix>, TelError> {
    let mut backers = Vec::with_capacity(names.len());
    for name in names {
        let backer = IdentifierPrefix::from_qb64(name).map_err(TelError::event)?;
        if !matches!(backer, IdentifierPrefix::Basic(_)) {
            return Err(TelError::Backers {
                reason: "a backer is not a key",
            });
        }
        if backers.contains(&backer) {
            return Err(TelError::Backers {
                reason: "a backer is named twice",
            });
        }
        backers.push(backer);
    }
    Ok(backers)
}

/// The threshold an event sets: zero without backers, otherwise one to their number.
fn toad(sad: &Sad, backers: usize) -> Result<usize, TelError> {
    let toad = usize::try_from(hex(text(sad, "bt")?)?).unwrap_or(usize::MAX);
    let fits = if backers == 0 {
        toad == 0
    } else {
        (1..=backers).contains(&toad)
    };
    if fits {
        Ok(toad)
    } else {
        Err(TelError::Backers {
            reason: "the threshold does not fit the backers",
        })
    }
}

/// keripy's `verifySigs`: the signatures that verify, one for each backer.
pub(crate) fn verified(
    signatures: &[IndexedSignature],
    backers: &[IdentifierPrefix],
    message: &[u8],
) -> Vec<IndexedSignature> {
    let key = |index: u32| -> Option<&VerificationKey> {
        match backers.get(usize::try_from(index).ok()?)? {
            IdentifierPrefix::Basic(basic) => Some(basic.key()),
            IdentifierPrefix::SelfAddressing(_) => None,
        }
    };
    let mut indices = Vec::new();
    let mut kept = Vec::new();
    for signature in signatures {
        let index = signature.index();
        let verifies = key(index).is_some_and(|key| key.verify(signature.raw(), message).is_ok());
        if !indices.contains(&index) && verifies {
            indices.push(index);
            kept.push(signature.clone());
        }
    }
    kept
}

/// A registry's state: who issues, where its log stands and who backs it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tever {
    issuer: IdentifierPrefix,
    registry: String,
    sequence_number: u128,
    said: String,
    kind: TelKind,
    toad: usize,
    backers: Vec<IdentifierPrefix>,
    no_backers: bool,
}

impl Tever {
    /// Accepts a registry's inception (`vcp`) and returns the registry's state.
    ///
    /// # Errors
    ///
    /// Returns a [`TelError`]; [`TelError::is_waiting`] tells an event that may be accepted
    /// later.
    pub fn incept<S: TelStore, L: Logs>(store: &mut S, logs: &L, message: &Message) -> Result<Self, TelError> {
        Self::incept_offered(store, logs, &Offered::read(message)?)
    }

    pub(crate) fn incept_offered<S: TelStore, L: Logs>(
        store: &mut S,
        logs: &L,
        offered: &Offered<'_>,
    ) -> Result<Self, TelError> {
        if offered.kind != TelKind::RegistryInception {
            return Err(TelError::Kind {
                found: offered.kind.as_str().to_owned(),
            });
        }
        let sad = offered.sad();
        if offered.sequence_number != 0 {
            return Err(TelError::Sequence {
                expected: 0,
                found: offered.sequence_number,
            });
        }
        let issuer = IdentifierPrefix::from_qb64(text(sad, "ii")?).map_err(TelError::event)?;
        let backers = backers(&texts(sad, "b")?)?;
        let toad = toad(sad, backers.len())?;
        let no_backers = texts(sad, "c")?.contains(&NO_BACKERS);
        if store.tel_event(offered.identifier, 0)?.is_some() {
            return Err(TelError::Held);
        }
        let (anchor, signatures) = offered.proven(logs, &issuer, &backers, toad)?;
        let logged = LoggedTelEvent::new(offered.event.clone(), anchor, signatures, backers.clone());
        store.put_tel_event(offered.identifier, 0, logged)?;
        Ok(Self {
            issuer,
            registry: offered.identifier.to_owned(),
            sequence_number: 0,
            said: offered.said.to_owned(),
            kind: TelKind::RegistryInception,
            toad,
            backers,
            no_backers,
        })
    }

    /// Restores a registry from the state told of it, which must name an event the store holds.
    ///
    /// # Errors
    ///
    /// Returns [`TelError::State`] or [`TelError::Store`].
    pub fn from_state<S: TelStore>(store: &S, state: &RegistryState) -> Result<Self, TelError> {
        let sequence_number = hex(&state.sequence_number).map_err(|_| TelError::State)?;
        let held = store.tel_event(&state.registry, sequence_number)?;
        let held = held.filter(|held| held.event().said() == Some(state.said.as_str()));
        let held = held.ok_or(TelError::State)?;
        let kind = TelKind::parse(&state.kind)
            .filter(|kind| matches!(kind, TelKind::RegistryInception | TelKind::RegistryRotation));
        let names: Vec<String> = held.backers().iter().filter_map(|backer| backer.qb64().ok()).collect();
        if names != state.backers {
            return Err(TelError::State);
        }
        Ok(Self {
            issuer: IdentifierPrefix::from_qb64(&state.issuer).map_err(|_| TelError::State)?,
            registry: state.registry.clone(),
            sequence_number,
            said: state.said.clone(),
            kind: kind.ok_or(TelError::State)?,
            toad: usize::try_from(hex(&state.toad).map_err(|_| TelError::State)?).map_err(|_| TelError::State)?,
            backers: held.backers().to_vec(),
            no_backers: state.traits.iter().any(|held| held == NO_BACKERS),
        })
    }

    /// Accepts a later event of the registry (`vrt`) or an event of one of its credentials
    /// (`iss`, `rev`). An issuance or revocation accepted before is accepted again.
    ///
    /// # Errors
    ///
    /// Returns a [`TelError`]; [`TelError::is_waiting`] tells an event that may be accepted
    /// later.
    pub fn update<S: TelStore, L: Logs>(
        &mut self,
        store: &mut S,
        logs: &L,
        message: &Message,
    ) -> Result<Accepted, TelError> {
        self.update_offered(store, logs, &Offered::read(message)?)
    }

    pub(crate) fn update_offered<S: TelStore, L: Logs>(
        &mut self,
        store: &mut S,
        logs: &L,
        offered: &Offered<'_>,
    ) -> Result<Accepted, TelError> {
        match offered.kind {
            TelKind::RegistryInception => Err(TelError::Kind {
                found: offered.kind.as_str().to_owned(),
            }),
            TelKind::RegistryRotation => self.rotate(store, logs, offered),
            TelKind::Issuance => self.issue(store, logs, offered),
            TelKind::Revocation => self.revoke(store, logs, offered),
            TelKind::BackedIssuance | TelKind::BackedRevocation if self.no_backers => Err(TelError::Backerless),
            TelKind::BackedIssuance | TelKind::BackedRevocation => Err(TelError::Unsupported {
                kind: offered.kind.as_str(),
            }),
        }
    }

    fn rotate<S: TelStore, L: Logs>(
        &mut self,
        store: &mut S,
        logs: &L,
        offered: &Offered<'_>,
    ) -> Result<Accepted, TelError> {
        if self.no_backers {
            return Err(TelError::Backerless);
        }
        let sad = offered.sad();
        if offered.identifier != self.registry {
            return Err(TelError::Registry);
        }
        let expected = self.sequence_number.checked_add(1);
        if Some(offered.sequence_number) != expected {
            return Err(TelError::Sequence {
                expected: expected.unwrap_or(u128::MAX),
                found: offered.sequence_number,
            });
        }
        if text(sad, "p")? != self.said {
            return Err(TelError::Prior);
        }
        let cuts = backers(&texts(sad, "br")?)?;
        let adds = backers(&texts(sad, "ba")?)?;
        if cuts.iter().any(|cut| !self.backers.contains(cut)) {
            return Err(TelError::Backers {
                reason: "a backer cut is not a backer",
            });
        }
        if adds.iter().any(|add| cuts.contains(add) || self.backers.contains(add)) {
            return Err(TelError::Backers {
                reason: "a backer added is cut or is a backer already",
            });
        }
        let kept = self.backers.iter().filter(|backer| !cuts.contains(backer));
        let turned: Vec<IdentifierPrefix> = kept.cloned().chain(adds).collect();
        let toad = toad(sad, turned.len())?;
        let (anchor, signatures) = offered.proven(logs, &self.issuer, &turned, toad)?;
        let logged = LoggedTelEvent::new(offered.event.clone(), anchor, signatures, turned.clone());
        store.put_tel_event(&self.registry, offered.sequence_number, logged)?;
        self.sequence_number = offered.sequence_number;
        offered.said.clone_into(&mut self.said);
        self.kind = TelKind::RegistryRotation;
        self.toad = toad;
        self.backers = turned;
        Ok(Accepted::Rotated)
    }

    fn issue<S: TelStore, L: Logs>(
        &self,
        store: &mut S,
        logs: &L,
        offered: &Offered<'_>,
    ) -> Result<Accepted, TelError> {
        if !self.no_backers {
            return Err(TelError::Backed);
        }
        if text(offered.sad(), "ri")? != self.registry {
            return Err(TelError::Registry);
        }
        if offered.sequence_number != 0 {
            return Err(TelError::Sequence {
                expected: 0,
                found: offered.sequence_number,
            });
        }
        if let Some(held) = store.tel_event(offered.identifier, 0)? {
            let same = held.event().said() == Some(offered.said);
            return if same {
                Ok(Accepted::Issued)
            } else {
                Err(TelError::Issued)
            };
        }
        let anchor = offered.anchored(logs, &self.issuer)?.ok_or(TelError::MissingAnchor)?;
        let logged = LoggedTelEvent::new(offered.event.clone(), anchor, Vec::new(), Vec::new());
        store.put_tel_event(offered.identifier, 0, logged)?;
        Ok(Accepted::Issued)
    }

    fn revoke<S: TelStore, L: Logs>(
        &self,
        store: &mut S,
        logs: &L,
        offered: &Offered<'_>,
    ) -> Result<Accepted, TelError> {
        if !self.no_backers {
            return Err(TelError::Backed);
        }
        let sad = offered.sad();
        if text(sad, "ri")? != self.registry {
            return Err(TelError::Registry);
        }
        if offered.sequence_number != 1 {
            return Err(TelError::Sequence {
                expected: 1,
                found: offered.sequence_number,
            });
        }
        let issuance = self.issuance(store, offered.identifier)?.ok_or(TelError::NotIssued)?;
        if Some(text(sad, "p")?) != issuance.event().said() {
            return Err(TelError::Prior);
        }
        if let Some(held) = store.tel_event(offered.identifier, 1)? {
            let same = held.event().said() == Some(offered.said);
            return if same {
                Ok(Accepted::Revoked)
            } else {
                Err(TelError::Revoked)
            };
        }
        let anchor = offered.anchored(logs, &self.issuer)?.ok_or(TelError::MissingAnchor)?;
        let logged = LoggedTelEvent::new(offered.event.clone(), anchor, Vec::new(), Vec::new());
        store.put_tel_event(offered.identifier, 1, logged)?;
        Ok(Accepted::Revoked)
    }

    /// The issuance of `credential`, when this registry issued it.
    fn issuance<S: TelStore>(&self, store: &S, credential: &str) -> Result<Option<LoggedTelEvent>, TelError> {
        let held = store.tel_event(credential, 0)?;
        Ok(held.filter(|held| held.event().sad().get_text("ri") == Some(self.registry.as_str())))
    }

    /// Returns the registry's state as told at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`TelError::Encoding`] for a value that cannot be written as qb64.
    pub fn state(&self, now: &Timestamp) -> Result<RegistryState, TelError> {
        let named = |prefix: &IdentifierPrefix| prefix.qb64().map_err(TelError::encoding);
        Ok(RegistryState {
            version: VERSION,
            registry: self.registry.clone(),
            sequence_number: format!("{:x}", self.sequence_number),
            said: self.said.clone(),
            issuer: named(&self.issuer)?,
            at: now.as_str().to_owned(),
            kind: self.kind.as_str().to_owned(),
            toad: format!("{:x}", self.toad),
            backers: self.backers.iter().map(named).collect::<Result<_, _>>()?,
            traits: if self.no_backers {
                vec![NO_BACKERS.to_owned()]
            } else {
                Vec::new()
            },
        })
    }

    /// Returns the state of `credential`, or `None` when this registry did not issue it.
    ///
    /// # Errors
    ///
    /// Returns [`TelError::Store`] or [`TelError::Encoding`].
    pub fn credential_state<S: TelStore>(
        &self,
        store: &S,
        credential: &str,
    ) -> Result<Option<CredentialState>, TelError> {
        let Some(issuance) = self.issuance(store, credential)? else {
            return Ok(None);
        };
        let revocation = store.tel_event(credential, 1)?;
        let (latest, number, kind) = match revocation {
            Some(revocation) => (revocation, 1_u8, TelKind::Revocation),
            None => (issuance, 0, TelKind::Issuance),
        };
        let field = |label: &str| latest.event().sad().get_text(label).unwrap_or_default().to_owned();
        Ok(Some(CredentialState {
            version: VERSION,
            credential: credential.to_owned(),
            sequence_number: format!("{number:x}"),
            said: field(DEFAULT_SAID_LABEL),
            registry: self.registry.clone(),
            registry_anchor: serde_json::Map::new(),
            anchor: Anchor {
                sequence_number: latest.anchor().sequence_number().value(),
                said: latest.anchor().said().qb64().map_err(TelError::encoding)?,
            },
            at: field("dt"),
            kind: kind.as_str().to_owned(),
        }))
    }

    /// Returns the sequence number of the latest event of `credential`, if issued here.
    ///
    /// # Errors
    ///
    /// Returns [`TelError::Store`] when the store fails.
    pub fn credential_sequence_number<S: TelStore>(
        &self,
        store: &S,
        credential: &str,
    ) -> Result<Option<u128>, TelError> {
        if self.issuance(store, credential)?.is_none() {
            return Ok(None);
        }
        Ok(Some(u128::from(store.tel_event(credential, 1)?.is_some())))
    }

    /// Returns the registry.
    #[must_use]
    pub fn registry(&self) -> &str {
        &self.registry
    }

    /// Returns the issuer, in whose log the registry's events are anchored.
    #[must_use]
    pub const fn issuer(&self) -> &IdentifierPrefix {
        &self.issuer
    }

    /// Returns the sequence number of the registry's latest event.
    #[must_use]
    pub const fn sequence_number(&self) -> u128 {
        self.sequence_number
    }

    /// Returns the SAID of the registry's latest event.
    #[must_use]
    pub fn said(&self) -> &str {
        &self.said
    }

    /// Returns the kind of the registry's latest event.
    #[must_use]
    pub const fn kind(&self) -> TelKind {
        self.kind
    }

    /// Returns the registry's backers.
    #[must_use]
    pub fn backers(&self) -> &[IdentifierPrefix] {
        &self.backers
    }

    /// Returns how many backers must sign a registry event.
    #[must_use]
    pub const fn toad(&self) -> usize {
        self.toad
    }

    /// Returns whether the registry takes no backers.
    #[must_use]
    pub const fn no_backers(&self) -> bool {
        self.no_backers
    }
}
