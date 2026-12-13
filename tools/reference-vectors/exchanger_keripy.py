"""Generates and checks exchange message vectors from the pinned keripy.

``crates/keri-exchange`` ports keripy's ``Exchanger`` (``src/keri/peer/exchanging.py``): an exchange
message (``exn``) is saved once its sender's signatures verify against the sender's log, waits when
the log or the signatures fall short, and is handed to the handler of its route. Each scenario
offers keripy, unmodified, key events and exchange messages through its parser, processes the
exchange escrow where a step says so, and records what keripy then holds, what it cued and what
the handlers were given. keripy's clock is pinned and moved by the steps. keripy is pinned in
``pyproject.toml`` and ``uv.lock`` beside this file; run from the repository root:

    uv sync --locked --project tools/reference-vectors
    DYLD_LIBRARY_PATH=/opt/homebrew/lib uv run --project tools/reference-vectors \\
        python tools/reference-vectors/exchanger_keripy.py --write   # or --check

``DYLD_LIBRARY_PATH`` is only needed where pysodium cannot find libsodium on its own.
"""

import datetime
import json
import pathlib
import sys

from keri import kering
from keri.app import habbing
from keri.core import coring, counting, eventing, parsing, signing
from keri.core.coring import MtrDex
from keri.help import helping
from keri.peer import exchanging

from kevery_keripy import STAMP, digest, signer
from reference import REFERENCE_SHA, REFERENCE_VERSION

GENERATED_ON = "2026-12-09"
START = datetime.datetime(2021, 1, 1, tzinfo=datetime.timezone.utc)
HANDLED = ["/known", "/refused"]


class Clock:
    """The time keripy reads, in seconds after the start."""

    def __init__(self):
        self.seconds = 0

    def now(self):
        return START + datetime.timedelta(seconds=self.seconds)

    def stamp(self):
        return helping.toIso8601(self.now())


class Handler:
    """A handler that remembers what it was given and refuses nothing unless told to."""

    def __init__(self, resource, accepts, handled):
        self.resource = resource
        self.accepts = accepts
        self.handled = handled

    def verify(self, serder, attachments=None, essr=None):
        return self.accepts

    def handle(self, serder, attachments=None, essr=None):
        self.handled.append(serder.said)


class Controller:
    """A controller of one or more keys, with the next set to rotate to."""

    def __init__(self, seed, count=1):
        self.keys = [signer(seed + index) for index in range(count)]
        self.next = [signer(seed + count + index) for index in range(count)]
        self.icp = eventing.incept(keys=[key.verfer.qb64 for key in self.keys], isith=str(count),
                                   ndigs=[digest(key) for key in self.next], nsith=str(count),
                                   code=MtrDex.Blake3_256)
        self.pre = self.icp.pre

    def log(self, serder, keys=None):
        keys = self.keys if keys is None else keys
        sigers = [key.sign(ser=serder.raw, index=index) for index, key in enumerate(keys)]
        return bytes(eventing.messagize(serder, sigers=sigers))

    def signed(self, serder, indices=(0,), keys=None, at=None, end=b""):
        """The message with the signatures of the keys at `indices`, said to be those of `at`."""
        keys = self.keys if keys is None else keys
        at = self.icp if at is None else at
        sigers = [keys[index].sign(ser=serder.raw, index=index) for index in indices]
        seal = eventing.SealEvent(i=at.pre, s=at.snh, d=at.said)
        return bytes(eventing.messagize(serder, sigers=sigers, seal=seal)) + bytes(end)


def exchange(sender, route, payload=None, prior=None, stamp=STAMP, embeds=None):
    return exchanging.exchange(route=route, sender=sender, payload=payload or {"m": "hello"}, dig=prior,
                               date=stamp, embeds=embeds)


def sealed(sender, raws, dest):
    """An `/essr/req` whose attributes are the digest of `raws` joined, with `raws` as its payloads."""
    diger = coring.Diger(ser=b"".join(raws), code=MtrDex.Blake3_256)
    serder, _ = exchanging.exchange(route="/essr/req", sender=sender, diger=diger, date=STAMP,
                                    modifiers={"src": sender, "dest": dest})
    return serder


def payloads(raws):
    group = counting.Counter(counting.Codens.ESSRPayloadGroup, count=len(raws), gvrsn=kering.Vrsn_1_0).qb64b
    return group + b"".join(coring.Texter(raw=raw).qb64b for raw in raws)


class Scenario:
    """Offers keripy one message at a time and snapshots what it holds after each."""

    def __init__(self, name, description):
        self.name = name
        self.description = description
        self.clock = Clock()
        self.steps = []
        self.handled = []
        helping.nowUTC = self.clock.now
        helping.nowIso8601 = self.clock.stamp
        self.context = habbing.openHby(name=name, temp=True, salt=signing.Salter(raw=b"0123456789abcdef").qb64)
        self.hby = self.context.__enter__()
        self.kevery = eventing.Kevery(db=self.hby.db, lax=True, local=False)
        handlers = [Handler("/known", True, self.handled), Handler("/refused", False, self.handled)]
        self.exchanger = exchanging.Exchanger(hby=self.hby, handlers=handlers)
        self.parser = parsing.Parser(kvy=self.kevery, exc=self.exchanger)

    def _snapshot(self, step):
        db = self.hby.db
        step["now"] = self.clock.stamp()
        step["saved"] = sorted(said for (said,), _ in db.exns.getItemIter())
        step["escrowed"] = sorted(said for (said,), _ in db.epse.getItemIter())
        step["payloads"] = {said: [texter.qb64 for texter in db.essrs.get(keys=(said,))]
                            for said in step["saved"] + step["escrowed"] if db.essrs.get(keys=(said,))}
        step["cues"] = list(self.exchanger.cues)
        self.exchanger.cues.clear()
        step["handled"] = list(self.handled)
        self.handled.clear()
        self.steps.append(step)
        return self

    def event(self, name, message):
        self.parser.parse(ims=bytearray(message))
        return self._snapshot({"name": name, "kind": "event", "message": message.decode("utf-8")})

    def exchange(self, name, message):
        self.parser.parse(ims=bytearray(message))
        return self._snapshot({"name": name, "kind": "exchange", "message": message.decode("utf-8")})

    def escrows(self, name, after):
        """Processes the escrow `after` seconds from the start."""
        self.clock.seconds = after
        self.exchanger.processEscrow()
        return self._snapshot({"name": name, "kind": "escrows"})

    def record(self):
        db = self.hby.db
        serialized = {}
        for (said,), _ in db.exns.getItemIter():
            try:
                serialized[said] = bytes(exchanging.serializeMessage(self.hby, said)).decode("utf-8")
            except Exception:  # keripy cannot verify what it kept
                serialized[said] = None
        responses = {prior: saider.qb64 for (prior,), saider in db.erpy.getItemIter()}
        self.context.__exit__(None, None, None)
        return {
            "name": self.name,
            "description": self.description,
            "steps": self.steps,
            "serialized": serialized,
            "responses": responses,
        }


def main():
    scenarios = []

    # A sender with one key.
    c = Controller(1)
    first, _ = exchange(c.pre, "/known")
    answer, _ = exchange(c.pre, "/known", payload={"m": "again"}, prior=first.said)
    unrouted, _ = exchange(c.pre, "/unknown")
    old, _ = exchange(c.pre, "/known", payload={"m": "old"}, stamp="2001-01-01T00:00:00.000000+00:00")
    scenarios.append(Scenario("single_signer",
                              "Messages signed by a sender whose log is held are saved and given to the handler"
                              " of their route; one without a handler is saved and cued as not found; one"
                              " offered twice is handled twice; one dated long ago is saved all the same.")
                     .event("inception", c.log(c.icp))
                     .exchange("message", c.signed(first))
                     .exchange("answer_to_it", c.signed(answer))
                     .exchange("route_without_a_handler", c.signed(unrouted))
                     .exchange("message_again", c.signed(first))
                     .exchange("dated_long_ago", c.signed(old))
                     .record())

    # A sender whose log arrives later.
    c = Controller(10)
    early, _ = exchange(c.pre, "/known")
    scenarios.append(Scenario("log_arrives_later",
                              "A message from a sender not seen yet waits and a query for the sender's log is"
                              " cued once; it is saved when the escrow is processed after the log arrived.")
                     .exchange("before_the_log", c.signed(early))
                     .exchange("before_the_log_again", c.signed(early))
                     .escrows("still_no_log", 1)
                     .event("inception", c.log(c.icp))
                     .escrows("log_held", 2)
                     .record())

    # A sender that rotates.
    c = Controller(20)
    rot = eventing.rotate(pre=c.pre, keys=[key.verfer.qb64 for key in c.next], dig=c.icp.said, sn=1,
                          ndigs=[digest(signer(29))])
    ahead, _ = exchange(c.pre, "/known", payload={"m": "new keys"})
    behind, _ = exchange(c.pre, "/known", payload={"m": "old keys"})
    scenarios.append(Scenario("rotated_signer",
                              "A message signed with keys of a rotation not held yet waits for it; once the"
                              " rotation is held, a message signed with the keys before it is still saved.")
                     .event("inception", c.log(c.icp))
                     .exchange("signed_after_the_rotation", c.signed(ahead, keys=c.next, at=rot))
                     .event("rotation", c.log(rot, keys=c.next))
                     .escrows("rotation_held", 1)
                     .exchange("signed_before_the_rotation", c.signed(behind))
                     .record())

    # Two keys, both needed.
    c = Controller(30, count=2)
    shared, _ = exchange(c.pre, "/known")
    scenarios.append(Scenario("signatures_arrive_apart",
                              "A message needing two signatures waits with the first, still waits when the"
                              " second is offered, and is saved with both when the escrow is processed.")
                     .event("inception", c.log(c.icp))
                     .exchange("first_signature", c.signed(shared, indices=(0,)))
                     .exchange("second_signature", c.signed(shared, indices=(1,)))
                     .escrows("both_held", 1)
                     .record())

    # Waiting too long.
    c = Controller(40, count=2)
    kept, _ = exchange(c.pre, "/known")
    scenarios.append(Scenario("escrow_runs_out",
                              "A message short of signatures still waits ten seconds after it was first"
                              " offered and is dropped after that.")
                     .event("inception", c.log(c.icp))
                     .exchange("first_signature", c.signed(kept, indices=(0,)))
                     .escrows("ten_seconds_later", 10)
                     .escrows("eleven_seconds_later", 11)
                     .exchange("second_signature", c.signed(kept, indices=(1,)))
                     .escrows("only_the_second_is_held", 12)
                     .record())

    # Signatures that do not count.
    c = Controller(50)
    other = Controller(53)
    basic = signer(56, transferable=False)
    stranger = signer(57, transferable=False)
    foreign, _ = exchange(c.pre, "/known", payload={"m": "foreign"})
    misnamed, _ = exchange(c.pre, "/known", payload={"m": "misnamed"})
    forged, _ = exchange(c.pre, "/known", payload={"m": "forged"})
    coupled, _ = exchange(basic.verfer.qb64, "/known", payload={"m": "coupled"})
    miscoupled, _ = exchange(basic.verfer.qb64, "/known", payload={"m": "miscoupled"})
    badly, _ = exchange(basic.verfer.qb64, "/known", payload={"m": "badly coupled"})
    wrong = eventing.SealEvent(i=c.pre, s="0", d=other.icp.said)
    scenarios.append(Scenario("signatures_that_do_not_count",
                              "A message signed by another identifier, or naming an event the sender's log"
                              " does not hold, is dropped; one whose signature does not verify waits; a"
                              " non-transferable sender's own signature saves its message, and another key's"
                              " or a wrong one does not.")
                     .event("inception", c.log(c.icp))
                     .event("other_inception", other.log(other.icp))
                     .exchange("signed_by_another", other.signed(foreign))
                     .exchange("names_an_event_not_in_the_log",
                               bytes(eventing.messagize(misnamed, seal=wrong,
                                                        sigers=[c.keys[0].sign(ser=misnamed.raw, index=0)])))
                     .exchange("signature_of_other_bytes",
                               bytes(eventing.messagize(forged, seal=eventing.SealEvent(i=c.pre, s="0",
                                                                                         d=c.icp.said),
                                                        sigers=[c.keys[0].sign(ser=b"other", index=0)])))
                     .exchange("own_key", bytes(eventing.messagize(coupled, cigars=[basic.sign(ser=coupled.raw)])))
                     .exchange("another_key",
                               bytes(eventing.messagize(miscoupled, cigars=[stranger.sign(ser=miscoupled.raw)])))
                     .exchange("own_key_over_other_bytes",
                               bytes(eventing.messagize(badly, cigars=[basic.sign(ser=b"other")])))
                     .record())

    # A handler that refuses.
    c = Controller(60, count=2)
    refused, _ = exchange(c.pre, "/refused")
    waiting, _ = exchange(c.pre, "/refused", payload={"m": "waiting"})
    scenarios.append(Scenario("handler_refuses",
                              "A message its route's handler refuses is not saved, whether offered whole or"
                              " completed in the escrow.")
                     .event("inception", c.log(c.icp))
                     .exchange("refused", c.signed(refused, indices=(0, 1)))
                     .exchange("first_signature", c.signed(waiting, indices=(0,)))
                     .exchange("second_signature", c.signed(waiting, indices=(1,)))
                     .escrows("both_held", 1)
                     .record())

    # Embedded messages.
    c = Controller(70)
    embedded = Controller(73)
    carrying, end = exchange(c.pre, "/known", embeds={"icp": embedded.log(embedded.icp)})
    late = Controller(76)
    carried, tail = exchange(late.pre, "/known", embeds={"icp": embedded.log(embedded.icp)})
    scenarios.append(Scenario("embedded_messages",
                              "A message carrying another with its signatures keeps them, saved at once or"
                              " after waiting for its sender's log.")
                     .event("inception", c.log(c.icp))
                     .exchange("carrying", c.signed(carrying, end=end))
                     .exchange("carrying_before_the_log", late.signed(carried, end=tail))
                     .event("late_inception", late.log(late.icp))
                     .escrows("log_held", 1)
                     .record())

    # ESSR payloads.
    c = Controller(80)
    late = Controller(83)
    dest = Controller(86).pre
    one = [b"a sealed stream for the recipient"]
    two = [b"the first half, ", b"the second half"]
    single = sealed(c.pre, one, dest)
    split = sealed(c.pre, two, dest)
    mismatched = sealed(c.pre, [b"other bytes"], dest)
    bare = sealed(c.pre, [b"never attached"], dest)
    waiting = sealed(late.pre, one, dest)
    scenarios.append(Scenario("essr_payloads",
                              "A message whose attributes are a digest is kept with its payloads when"
                              " they join to that digest, waits with them for its sender's log, and is"
                              " refused without them or with others.")
                     .event("inception", c.log(c.icp))
                     .exchange("one_payload", c.signed(single, end=payloads(one)))
                     .exchange("two_payloads", c.signed(split, end=payloads(two)))
                     .exchange("other_payloads", c.signed(mismatched, end=payloads(one)))
                     .exchange("no_payloads", c.signed(bare))
                     .exchange("before_the_log", late.signed(waiting, end=payloads(one)))
                     .event("late_inception", late.log(late.icp))
                     .escrows("log_held", 1)
                     .record())

    fixture = {
        "schema_version": 1,
        "upstream": "https://github.com/WebOfTrust/keripy.git",
        "reference_sha": REFERENCE_SHA,
        "reference_version": REFERENCE_VERSION,
        "generated_on": GENERATED_ON,
        "sources": ["src/keri/peer/exchanging.py", "src/keri/core/parsing.py", "src/keri/db/basing.py"],
        "start": STAMP,
        "handlers": HANDLED,
        "scenarios": scenarios,
    }

    output = (pathlib.Path(__file__).resolve().parents[2] / "crates" / "keri-exchange" / "fixtures"
              / "exchanger-keripy" / "v1.json")
    rendered = json.dumps(fixture, indent=2, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        if output.read_text(encoding="utf-8") != rendered:
            raise SystemExit("exchanger-keripy fixture is stale; run with --write")
    elif "--write" in sys.argv:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)


if __name__ == "__main__":
    main()
