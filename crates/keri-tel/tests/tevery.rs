//! What the recorded scenarios do not compare: signatures offered apart, a registry of one's
//! own, events without their couple, and waiting events dropped by age.

mod support;

use keri_protocol::event::timestamp::Timestamp;
use keri_tel::{Accepted, Processed, TelError, TelStore, Tevery, Waiting};
use support::{Failure, fixture, now};

#[test]
fn signatures_offered_apart_are_counted_together() -> Result<(), Failure> {
    let scenario = fixture()?.scenario("backed_registry")?;
    let (logs, now) = (scenario.logs()?, now()?);
    let mut tevery = Tevery::new();
    let first = tevery.process(&logs, &scenario.step("inception_with_one_signature")?, &now)?;
    assert_eq!(first, Processed::Escrowed(Waiting::BackerSignatures));
    let second = tevery.process(&logs, &scenario.further("inception_with_the_other_signature")?, &now)?;
    assert_eq!(second, Processed::Accepted(Accepted::Incepted));
    assert_eq!(tevery.escrowed_event_count()?, 0);
    let registry = tevery.registries().next().ok_or("no registry")?.registry().to_owned();
    let held = tevery.store().tel_event(&registry, 0)?.ok_or("no inception")?;
    assert_eq!(held.backer_signatures().len(), 2);
    Ok(())
}

#[test]
fn a_sweep_accepts_an_event_once_its_signatures_are_gathered() -> Result<(), Failure> {
    let scenario = fixture()?.scenario("backed_registry")?;
    let (logs, now) = (scenario.logs()?, now()?);
    let mut tevery = Tevery::new();
    tevery.process(&logs, &scenario.step("rotation_before_the_inception")?, &now)?;
    tevery.process(&logs, &scenario.step("inception")?, &now)?;
    assert_eq!(tevery.escrowed_event_count()?, 1);
    tevery.process_escrows(&logs, &now)?;
    assert_eq!(tevery.escrowed_event_count()?, 0);
    assert_eq!(
        tevery.registries().next().map(keri_tel::Tever::sequence_number),
        Some(1)
    );
    Ok(())
}

#[test]
fn a_registry_of_ones_own_is_accepted_before_its_backers_signed() -> Result<(), Failure> {
    let scenario = fixture()?.scenario("backed_registry")?;
    let (logs, now) = (scenario.logs()?, now()?);
    let inception = scenario.step("inception_with_one_signature")?;
    let registry = inception.event().sad().get_text("i").ok_or("no registry")?.to_owned();
    let mut tevery = Tevery::new();
    tevery.own(&registry);
    let first = tevery.process(&logs, &inception, &now)?;
    assert_eq!(first, Processed::Accepted(Accepted::Incepted));
    let held = tevery.store().tel_event(&registry, 0)?.ok_or("no inception")?;
    assert_eq!(held.backer_signatures().len(), 1);
    // The other backer's signature is added to the event held; one that does not verify is not.
    let second = tevery.process(&logs, &scenario.further("inception_with_the_other_signature")?, &now)?;
    assert_eq!(second, Processed::Duplicate);
    let held = tevery.store().tel_event(&registry, 0)?.ok_or("no inception")?;
    assert_eq!(held.backer_signatures().len(), 2);
    tevery.process(&logs, &scenario.step("inception")?, &now)?;
    let held = tevery.store().tel_event(&registry, 0)?.ok_or("no inception")?;
    assert_eq!(held.backer_signatures().len(), 2);
    Ok(())
}

#[test]
fn an_event_without_its_couple_is_refused() -> Result<(), Failure> {
    let scenario = fixture()?.scenario("anchorless")?;
    let (logs, now) = (scenario.logs()?, now()?);
    let mut tevery = Tevery::new();
    let refused = tevery.process(&logs, &scenario.further("issuance_without_a_couple")?, &now);
    assert!(matches!(refused, Err(TelError::Unanchored)));
    assert_eq!(tevery.escrowed_event_count()?, 0);
    Ok(())
}

#[test]
fn waiting_events_are_dropped_by_age() -> Result<(), Failure> {
    let scenario = fixture()?.scenario("out_of_order")?;
    let logs = scenario.logs()?;
    let early = Timestamp::parse("2021-01-01T00:00:00.000000+00:00")?;
    let late = Timestamp::parse("2021-01-01T00:10:00.000000+00:00")?;
    let mut tevery = Tevery::new();
    tevery.process(&logs, &scenario.step("revocation_before_its_registry")?, &early)?;
    tevery.process(&logs, &scenario.step("issuance_before_its_registry")?, &late)?;
    // Offered again, an event has waited since it was first offered.
    tevery.process(&logs, &scenario.step("revocation_before_its_registry")?, &late)?;
    assert_eq!(tevery.expire_escrows(&early)?, 0);
    assert_eq!(tevery.expire_escrows(&late)?, 1);
    assert_eq!(tevery.escrowed_event_count()?, 1);
    Ok(())
}

#[test]
fn a_credential_is_of_the_registry_that_issued_it() -> Result<(), Failure> {
    let scenario = fixture()?.scenario("out_of_order")?;
    let (logs, now) = (scenario.logs()?, now()?);
    let mut tevery = Tevery::new();
    for step in scenario.steps.iter().filter(|step| step.kind == "tel") {
        let _ = tevery.process(&logs, &step.message()?, &now);
    }
    tevery.process_escrows(&logs, &now)?;
    let last = scenario.steps.last().ok_or("no step")?;
    for (credential, state) in &last.credentials {
        let registry = tevery.registry_of(credential)?.ok_or("no registry")?;
        assert_eq!(state.get("ri").and_then(|ri| ri.as_str()), Some(registry.registry()));
    }
    assert!(
        tevery
            .registry_of("EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")?
            .is_none()
    );
    Ok(())
}
