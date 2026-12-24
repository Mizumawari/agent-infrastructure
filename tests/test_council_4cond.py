"""Four-condition council controls, driven by synthetic agents (no network, no real seats)."""
import hashlib
import json
import os
import sqlite3
import tempfile
import unittest

from agentinfra import council_signal as cs
from agentinfra.council import audit_log, chair_lock, step

CHAIR = "muse"


def sha(body):
    return hashlib.sha256(body).hexdigest()


class Base(unittest.TestCase):
    seats = ["a", "b", "c"]

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = temp.name
        self.db = temp.name + "/isolated.db"
        self.now = 100
        self.m = dict(meeting="m")
        self.base = dict(self.m, packet="pk1")

    def send(self, event):
        return step(self.db, event, clock=lambda: self.now)

    def create(self, **extra):
        return self.send(dict(self.base, seats=self.seats, seconds=600, **extra))

    def submit(self, seat, phase="initial", **extra):
        return self.send(dict(self.base, phase=phase, seat=seat, ref=f"{phase}-{seat}", **extra))


class SealedBase(Base):
    def setUp(self):
        super().setUp()
        self.create(gate=True)
        self.store = cs.SealedStore(self.dir + "/sealed")
        self.drop = {}
        self.issued = {cs.request_event_id("m", "initial", s) for s in self.seats}

    def reply(self, seat, body, phase="initial", tail="", **over):
        locator = f"drop-{seat}-{phase}"
        self.drop[locator] = body
        signal = dict(event_id=f"r-{seat}-{phase}", type="job.done", to=CHAIR, ref=locator,
                      sha256=sha(body), summary=f"council/v1 packet=pk1{tail}",
                      caused_by=cs.request_event_id("m", phase, seat), **{"from": seat})
        signal.update(over)
        return signal

    def ingest(self, signal, issued=None):
        return cs.ingest(self.db, self.store, signal, self.drop.__getitem__, chair=CHAIR,
                         meeting="m", issued=self.issued if issued is None else issued,
                         clock=lambda: self.now)



class SealedSubmission(SealedBase):
    """1. Secret submission: chair-only store, digest, no leak before everyone has answered."""

    def test_store_permissions_and_digest(self):
        self.ingest(self.reply("a", b"secret answer A"))
        root = self.dir + "/sealed"
        self.assertEqual(os.stat(root).st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(root + "/m").st_mode & 0o777, 0o700)
        ref = cs.issue_ref("a", "initial", sha(b"secret answer A"))
        self.assertEqual(os.stat(f"{root}/m/{ref}").st_mode & 0o777, 0o600)
        self.assertEqual(self.store.get("m", ref, sha(b"secret answer A")), b"secret answer A")

    def test_no_leak_before_all_submitted(self):
        body = b"secret answer A"
        state = self.ingest(self.reply("a", body))
        blob = json.dumps(state)
        ref = cs.issue_ref("a", "initial", sha(body))
        for hidden in (ref, sha(body), sha(body)[:16], "secret"):
            self.assertNotIn(hidden, blob)
        self.assertEqual(state["published"], {})
        self.assertIsNone(state["partial"])
        # errors for other seats' attempts reveal nothing either
        for bad in [self.reply("b", body, sha256=sha(b"x")), self.reply("b", b"other", **{"from": "z"})]:
            with self.assertRaises(ValueError) as caught:
                self.ingest(bad)
            self.assertNotIn(sha(body)[:16], str(caught.exception))
        self.ingest(self.reply("b", b"B"))
        state = self.ingest(self.reply("c", b"C"))
        self.assertEqual(state["phase"], "gate")
        self.assertEqual(state["published"]["initial"]["a"], dict(ref=ref, digest=sha(body)))

    def test_rewrite_after_submission_detected(self):
        body = b"original"
        self.ingest(self.reply("a", body))
        ref = cs.issue_ref("a", "initial", sha(body))
        with open(f"{self.dir}/sealed/m/{ref}", "wb") as fh:
            fh.write(b"tampered")
        self.assertRaises(ValueError, self.store.get, "m", ref, sha(body))
        self.assertRaises(ValueError, self.store.put, "m", ref, b"another body")

    def test_same_ref_different_digest_refused(self):
        self.submit("a", digest="1" * 64)
        self.assertRaises(ValueError, self.submit, "a", digest="2" * 64)
        self.submit("a", digest="1" * 64)  # identical retry is idempotent
        self.assertRaises(ValueError, self.submit, "a", digest="nothex")


class SenderAuthentication(SealedBase):
    """2. Seat from the signal sender, chair-only addressing, request linkage, chair-issued ref."""

    def test_rejections(self):
        good = self.reply("a", b"A")
        cases = {
            "spoofed sender": dict(good, **{"from": "outsider"}),
            "sender claims another seat's request": dict(good, **{"from": "b"}),
            "to all": dict(good, to="all"),
            "to chair and seat": dict(good, to=[CHAIR, "b"]),
            "to a topic": dict(good, to="topic:council"),
            "foreign caused_by": dict(good, caused_by=cs.request_event_id("other", "initial", "a")),
            "unissued request": dict(good, caused_by=cs.request_event_id("m", "final", "a")),
            "missing sha256": {k: v for k, v in good.items() if k != "sha256"},
            "short sha256": dict(good, sha256="ab" * 8),
            "body does not match sha256": dict(good, sha256=sha(b"different")),
            "stale packet": dict(good, summary="council/v1 packet=pk0"),
            "wrong type": dict(good, type="note.posted"),
            "path locator": dict(good, ref="../../etc/passwd"),
            "smuggled seat field": dict(good, summary="council/v1 packet=pk1 seat=b"),
        }
        for name, signal in cases.items():
            with self.subTest(name), self.assertRaises(ValueError):
                self.ingest(signal)
        self.assertEqual(self.send(self.m)["pending"], self.seats)
        self.assertFalse(os.path.exists(self.dir + "/sealed/m"))

    def test_external_ref_has_no_effect(self):
        body = b"A"
        self.ingest(self.reply("a", body))
        hidden = cs.issue_ref("a", "initial", sha(body))
        # b names a's hidden ref as its locator: it is only a drop key, the issued ref differs,
        # and the answer is accepted like any other (no "receipt already used" oracle)
        self.drop[hidden] = b"B"
        state = self.ingest(self.reply("b", b"B", ref=hidden))
        self.assertEqual(state["pending"], ["c"])
        self.assertNotEqual(cs.issue_ref("b", "initial", sha(b"B")), hidden)
        # identical bodies from two seats get distinct refs
        self.assertNotEqual(cs.issue_ref("a", "initial", sha(body)), cs.issue_ref("c", "initial", sha(body)))

    def test_digest_rewrite_via_signal_refused(self):
        self.ingest(self.reply("a", b"first"))
        self.assertRaises(ValueError, self.ingest, self.reply("a", b"second", event_id="r-a-2"))
        self.ingest(self.reply("a", b"first"))  # retry of the same reply

    def test_request_signals(self):
        reqs = cs.requests_for(self.send(self.m), deadline="2026-12-24T12:00:00+09:00")
        self.assertEqual([r["to"] for r in reqs], self.seats)
        self.assertEqual(reqs[0]["event_id"], "council:m:initial:a")
        self.assertEqual(reqs[0]["type"], "review.requested")
        self.assertRaises(ValueError, cs.request_event_id, "m" * 80, "initial", "s" * 30)


class Departure(Base):
    """3. absent / declined / interrupted, required seats, abort/close, terminal-only partial."""

    def test_required_absent_falls_back_with_partial(self):
        self.create(required=["a"])
        self.submit("b")
        state = self.send(self.m)
        self.assertIsNone(state["partial"])
        state = self.send(dict(self.m, seat="a", leave="absent"))
        self.assertEqual((state["phase"], state["ended"]), ("async_fallback", "required_left"))
        self.assertEqual(state["left"]["a"], dict(status="absent", phase="initial"))
        self.assertEqual(state["partial"], {"initial": {"b": {"ref": "initial-b"}}})
        self.assertEqual(state["published"], {})
        self.assertRaises(ValueError, self.submit, "c")

    def test_optional_decline_completes_with_rest(self):
        self.create(required=["a"])
        self.submit("a")
        self.submit("b")
        state = self.send(dict(self.m, seat="c", leave="declined", phase="initial"))
        self.assertEqual(state["phase"], "challenge")
        self.assertEqual(state["pending"], ["a", "b"])
        self.assertRaises(ValueError, self.submit, "a", "challenge", reply_to="c")  # no initial from c
        self.submit("a", "challenge", reply_to="b")
        self.submit("b", "challenge", reply_to="a")
        self.submit("a", "final", decision="keep")
        state = self.submit("b", "final", decision="defer")
        self.assertEqual((state["phase"], state["ended"]), ("closed", "complete"))
        self.assertEqual(set(state["published"]["final"]), {"a", "b"})
        self.assertRaises(ValueError, self.submit, "c")

    def test_decline_via_signal(self):
        self.create()
        store = cs.SealedStore(self.dir + "/sealed")
        signal = dict(event_id="r-c", type="job.done", to=CHAIR, ref="none",
                      summary="council/v1 packet=pk1 declined",
                      caused_by=cs.request_event_id("m", "initial", "c"), **{"from": "c"})
        issued = {cs.request_event_id("m", "initial", "c")}
        state = cs.ingest(self.db, store, signal, None, chair=CHAIR, meeting="m", issued=issued,
                          clock=lambda: self.now)
        self.assertEqual(state["left"]["c"]["status"], "declined")
        self.assertEqual(audit_log(self.db, "m")[-1]["source_event_id"], "r-c")

    def test_quorum_lost(self):
        self.create()
        self.send(dict(self.m, seat="a", leave="declined", phase="initial"))
        state = self.send(dict(self.m, seat="b", leave="absent"))
        self.assertEqual((state["phase"], state["ended"]), ("async_fallback", "quorum_lost"))

    def test_abort_and_close(self):
        self.create()
        self.submit("a")
        state = self.send(dict(self.m, command="abort", reason="wrong-question"))
        self.assertEqual((state["phase"], state["ended"]), ("aborted", "chair_abort"))
        self.assertEqual(state["partial"], {"initial": {"a": {"ref": "initial-a"}}})
        self.send(dict(self.m, command="abort", reason="wrong-question"))  # idempotent
        self.assertRaises(ValueError, self.send, dict(self.m, command="close"))
        self.send(dict(self.m, meeting="n", packet="pk1", seats=self.seats, seconds=600))
        state = self.send(dict(meeting="n", command="close"))
        self.assertEqual((state["phase"], state["ended"]), ("closed", "chair_close"))

    def test_expired_partial_and_interrupted(self):
        self.create()
        self.submit("a")
        self.send(dict(self.m, seat="c", leave="declined", phase="initial"))
        self.assertIsNone(self.send(self.m)["partial"])
        self.now = 700
        state = self.send(self.m)
        self.assertEqual(state["phase"], "expired")
        self.assertEqual(state["left"]["b"], dict(status="interrupted", phase="initial"))
        self.assertEqual(state["left"]["c"]["status"], "declined")
        self.assertEqual(state["pending"], ["b"])
        self.assertEqual(state["partial"], {"initial": {"a": {"ref": "initial-a"}}})
        self.assertRaises(ValueError, self.send, dict(self.m, seat="b", leave="absent"))


class Budget(Base):
    """4. reserve before the call, settle after; reservations count until settled."""

    limits = dict(max_calls=3, max_input_tokens=1000, max_output_tokens=300)

    def setUp(self):
        super().setUp()
        self.create(budget=self.limits)

    def reserve(self, seat, phase="initial", i=300, o=100):
        return self.send(dict(self.m, reserve=dict(seat=seat, phase=phase, input_tokens=i, output_tokens=o)))

    def settle(self, seat, phase="initial", i=300, o=100):
        return self.send(dict(self.m, settle=dict(seat=seat, phase=phase, input_tokens=i, output_tokens=o)))

    def test_reservation_over_limit_refused(self):
        self.reserve("a")
        self.reserve("b")
        self.assertRaises(ValueError, self.reserve, "c", i=401)  # 300+300+401 > 1000 while held
        state = self.reserve("c", i=400)
        self.assertEqual(len(state["budget"]["open"]), 3)
        self.settle("a")
        self.assertRaises(ValueError, self.reserve, "a")  # 4th call > max_calls

    def test_double_and_foreign_settle_refused(self):
        self.reserve("a")
        self.assertRaises(ValueError, self.reserve, "a", i=10)
        self.assertRaises(ValueError, self.settle, "b")          # other seat's reservation
        self.assertRaises(ValueError, self.settle, "a", "challenge")
        self.settle("a")
        self.assertRaises(ValueError, self.settle, "a")          # nothing left to settle
        self.assertRaises(ValueError, self.reserve, "a", "final")  # not the active round

    def test_unbudgeted_submission_refused(self):
        self.assertRaises(ValueError, self.submit, "a")
        self.reserve("a")
        self.assertRaises(ValueError, self.submit, "a")  # reserved but not settled
        self.settle("a")
        self.assertEqual(self.submit("a")["pending"], ["b", "c"])

    def test_actual_overrun_halts(self):
        self.reserve("a")
        self.reserve("b")
        state = self.settle("a", o=350)
        self.assertEqual((state["phase"], state["ended"]), ("halted_budget", "budget"))
        self.assertTrue(state["budget"]["over"])
        self.assertRaises(ValueError, self.reserve, "c")
        state = self.settle("b")  # in-flight calls can still be recorded after the halt
        self.assertEqual(state["budget"]["used"], dict(calls=2, input_tokens=600, output_tokens=450))
        self.assertEqual(state["budget"]["open"], [])

    def test_bad_budget(self):
        for budget in [dict(max_calls=1), dict(self.limits, max_calls=0), dict(self.limits, max_calls=True)]:
            self.assertRaises(ValueError, self.send, dict(self.base, meeting="x", seats=self.seats,
                                                          seconds=60, budget=budget))
        self.assertRaises(ValueError, self.send, dict(self.base, meeting="x", seats=["a", "b"],
                                                      seconds=60, required=["z"]))


class TwoStage(Base):
    """5. Chair gate between initial and challenge."""

    def setUp(self):
        super().setUp()
        self.create(gate=True)

    def initial_all(self):
        for s in self.seats:
            state = self.submit(s)
        return state

    def test_async_close_skips_challenge(self):
        self.submit("a")
        self.assertRaises(ValueError, self.submit, "a", "challenge", reply_to="b")
        self.assertRaises(ValueError, self.send, dict(self.m, verdict="async_close", reason="r1"))
        state = self.initial_all()
        self.assertEqual((state["phase"], state["pending"]), ("gate", []))
        self.assertRaises(ValueError, self.submit, "a", "challenge", reply_to="b")
        state = self.send(dict(self.m, verdict="async_close", reason="agree"))
        self.assertEqual((state["phase"], state["ended"]), ("async_closed", "async_close"))
        self.assertEqual(set(state["published"]["initial"]), set(self.seats))
        self.assertEqual(state["partial"], {})
        self.assertNotIn("challenge", state["published"])
        self.assertEqual(cs.requests_for(state), [])  # nobody is woken again
        self.send(dict(self.m, verdict="async_close", reason="agree"))  # idempotent resend
        self.assertRaises(ValueError, self.send, dict(self.m, verdict="escalate", reason="agree"))
        self.assertRaises(ValueError, self.submit, "a", "challenge", reply_to="b")

    def test_escalate_runs_full_protocol(self):
        self.initial_all()
        state = self.send(dict(self.m, verdict="escalate", reason="split-hypotheses"))
        self.assertEqual(state["phase"], "challenge")
        self.assertRaises(ValueError, self.send, dict(self.m, verdict="async_close", reason="x"))
        self.send(dict(self.m, verdict="escalate", reason="split-hypotheses"))
        for s, t in zip(self.seats, ["b", "c", "a"]):
            self.submit(s, "challenge", reply_to=t)
        for s in self.seats:
            state = self.submit(s, "final", decision="revise")
        self.assertEqual((state["phase"], state["ended"]), ("closed", "complete"))
        self.assertEqual(state["gate"]["verdict"], dict(verdict="escalate", reason="split-hypotheses"))

    def test_gate_can_expire(self):
        self.initial_all()
        self.now = 700
        state = self.send(self.m)
        self.assertEqual((state["phase"], state["interrupted"]), ("expired", "gate"))
        self.assertIn("initial", state["published"])


class NoObjectionAndAudit(Base):
    """6. no_objection, early end, append-only audit log, chair lock, legacy default."""

    def test_all_no_objection_ends_early(self):
        self.create()
        for s in self.seats:
            self.submit(s)
        self.submit("a", "challenge", no_objection=True)
        self.assertRaises(ValueError, self.submit, "b", "challenge", no_objection=True, reply_to="a")
        self.assertRaises(ValueError, self.submit, "b", "challenge", no_objection="yes")
        self.submit("b", "challenge", no_objection=True)
        state = self.submit("c", "challenge", no_objection=True)
        self.assertEqual((state["phase"], state["ended"]), ("closed", "no_objection"))
        self.assertNotIn("final", state["published"])

    def test_mixed_challenge_goes_to_final(self):
        self.create()
        for s in self.seats:
            self.submit(s)
        self.submit("a", "challenge", no_objection=True)
        self.submit("b", "challenge", no_objection=True)
        self.assertEqual(self.submit("c", "challenge", reply_to="a")["phase"], "final")

    def test_legacy_create_is_implicit_escalate(self):
        state = self.create()
        self.assertEqual(state["gate"], dict(mode="implicit", verdict=None))
        for s in self.seats:
            state = self.submit(s)
        self.assertEqual(state["phase"], "challenge")
        self.assertRaises(ValueError, self.send, dict(self.m, verdict="async_close", reason="r"))

    def test_audit_log_append_only(self):
        self.create()
        self.send(dict(self.base, phase="initial", seat="a", ref="ra", source="sig-1"))
        self.send(dict(self.base, phase="initial", seat="a", ref="ra", source="sig-1"))  # retry: no row
        rows = audit_log(self.db, "m")
        self.assertEqual([(r["kind"], r["seat"], r["ref"]) for r in rows],
                         [("create", None, None), ("submit", "a", "ra")])
        self.assertEqual((rows[1]["at"], rows[1]["source_event_id"]), (100, "sig-1"))
        conn = sqlite3.connect(self.db)
        for sql in ("DELETE FROM council_shadow_log", "UPDATE council_shadow_log SET ref='x'"):
            self.assertRaises(sqlite3.DatabaseError, conn.execute, sql)
        conn.close()
        self.assertRaises(ValueError, self.send, dict(self.base, phase="initial", seat="b",
                                                      ref="rb", source="https://x/y"))

    def test_chair_lock(self):
        with chair_lock(self.db):
            with self.assertRaises(BlockingIOError):
                with chair_lock(self.db):
                    pass
        with chair_lock(self.db):
            pass
        self.assertEqual(os.stat(self.db + ".lock").st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()


class CodexCounterexamples(SealedBase):
    """Regressions for the 2026-12-24 Codex verification counterexamples (one test each)."""

    def decline(self, seat, phase="initial", **over):
        signal = dict(event_id=f"d-{seat}-{phase}", type="job.done", to=CHAIR, ref="none",
                      summary="council/v1 packet=pk1 declined",
                      caused_by=cs.request_event_id("m", phase, seat), **{"from": seat})
        signal.update(over)
        return signal

    def test_1_unissued_decline_refused_and_issued_mandatory(self):
        self.send(dict(self.m, command="abort"))  # fresh meeting with a required seat
        self.send(dict(meeting="m2", packet="pk1", seats=self.seats, seconds=600, gate=True,
                       required=["a"]))
        signal = self.decline("a", "challenge", caused_by=cs.request_event_id("m2", "challenge", "a"))
        issued = {cs.request_event_id("m2", "initial", s) for s in self.seats}
        ingest = lambda sig, **kw: cs.ingest(self.db, self.store, sig, None, chair=CHAIR,
                                             meeting="m2", clock=lambda: self.now, **kw)
        self.assertRaises(ValueError, ingest, signal, issued=issued)
        self.assertRaises(TypeError, ingest, signal)              # issued can no longer be omitted
        self.assertRaises(ValueError, ingest, signal, issued=None)
        state = self.send(dict(meeting="m2"))
        self.assertEqual((state["phase"], state["left"]), ("initial", {}))

    def test_2_stale_decline_after_submission_refused(self):
        self.send(dict(self.m, command="abort"))
        self.send(dict(meeting="m2", packet="pk1", seats=self.seats, seconds=600, gate=True,
                       required=["a"]))
        issued = {cs.request_event_id("m2", "initial", s) for s in self.seats}
        ingest = lambda sig: cs.ingest(self.db, self.store, sig, self.drop.__getitem__, chair=CHAIR,
                                       meeting="m2", issued=issued, clock=lambda: self.now)
        for seat in self.seats:
            ingest(self.reply(seat, seat.encode(), caused_by=cs.request_event_id("m2", "initial", seat)))
        late = self.decline("a", caused_by=cs.request_event_id("m2", "initial", "a"))
        self.assertRaises(ValueError, ingest, late)                # during gate
        state = self.send(dict(meeting="m2"))
        self.assertEqual((state["phase"], state["left"]), ("gate", {}))
        # also refused while the round is still open but this seat already answered
        self.send(dict(meeting="m3", packet="pk1", seats=self.seats, seconds=600, required=["a"]))
        self.send(dict(meeting="m3", packet="pk1", phase="initial", seat="a", ref="i-a"))
        for event in (dict(meeting="m3", seat="a", leave="declined", phase="initial"),
                      dict(meeting="m3", seat="b", leave="declined", phase="challenge"),
                      dict(meeting="m3", seat="b", leave="absent", phase="initial")):
            with self.subTest(event):
                self.assertRaises(ValueError, self.send, event)
        state = self.send(dict(meeting="m3", seat="b", leave="declined", phase="initial"))
        self.assertEqual(state["left"]["b"], dict(status="declined", phase="initial"))

    def test_3_inactive_round_error_does_not_reveal_submissions(self):
        self.ingest(self.reply("b", b"B"))  # b answered initial, c has not
        errors = set()
        for target in ("b", "c", "zz"):
            try:
                self.submit("a", "challenge", reply_to=target)
            except ValueError as exc:
                errors.add(str(exc))
        self.assertEqual(errors, {"conflicting submission or inactive phase"})
        for target in ("b", "c"):  # same via the signal path: unissued challenge request
            signal = self.reply("a", b"x", "challenge", f" reply_to={target}")
            try:
                self.ingest(signal)
            except ValueError as exc:
                errors.add(str(exc))
        self.assertEqual(len(errors - {"conflicting submission or inactive phase"}), 1)
        self.assertEqual(self.send(self.m)["pending"], ["a", "c"])

    def test_4_resubmission_needs_its_own_settled_call(self):
        self.send(dict(meeting="m2", packet="pk1", seats=self.seats, seconds=600,
                       budget=dict(max_calls=9, max_input_tokens=9000, max_output_tokens=900)))
        call = dict(seat="a", phase="initial", input_tokens=10, output_tokens=5)
        self.send(dict(meeting="m2", reserve=call))
        self.send(dict(meeting="m2", settle=call))
        self.send(dict(meeting="m2", reserve=call))               # retry reservation
        submit = dict(meeting="m2", packet="pk1", phase="initial", seat="a", ref="i-a")
        self.assertRaises(ValueError, self.send, submit)          # retry not settled yet
        self.send(dict(meeting="m2", settle=call))
        state = self.send(submit)
        self.assertEqual((state["pending"], state["budget"]["open"]), (["b", "c"], []))
        self.assertRaises(ValueError, self.send, dict(meeting="m2", reserve=call))  # already answered
        # one settled call funds one submission only (a's spare settle cannot pay for b)
        b = dict(call, seat="b")
        self.assertRaises(ValueError, self.send, dict(submit, seat="b", ref="i-b"))
        self.send(dict(meeting="m2", reserve=b))
        self.send(dict(meeting="m2", settle=b))
        self.assertEqual(self.send(dict(submit, seat="b", ref="i-b"))["pending"], ["c"])

    def test_5_audit_rows_cannot_be_replaced(self):
        with sqlite3.connect(self.db) as conn:
            rowid = conn.execute("SELECT min(rowid) FROM council_shadow_log").fetchone()[0]
            for sql in ("INSERT OR REPLACE INTO council_shadow_log(rowid, at, meeting, kind) "
                        "VALUES (?, 0, 'm', 'changed')",
                        "REPLACE INTO council_shadow_log(rowid, at, meeting, kind) "
                        "VALUES (?, 0, 'm', 'changed')"):
                with self.subTest(sql), self.assertRaises(sqlite3.DatabaseError):
                    conn.execute(sql, (rowid,))
        self.assertEqual(audit_log(self.db, "m")[0]["kind"], "create")
        self.send(dict(self.m, command="close"))                  # normal appends still work
        self.assertEqual(audit_log(self.db, "m")[-1]["kind"], "close")

    def test_6_direct_decline_must_name_the_pending_round(self):
        # Codex re-verification 1: required seat answers initial, then declines with no phase.
        self.send(dict(meeting="m4", packet="pk1", seats=self.seats, seconds=600, required=["a"]))
        self.send(dict(meeting="m4", packet="pk1", phase="initial", seat="a", ref="i-a"))
        for event in (dict(meeting="m4", seat="a", leave="declined"),            # phase omitted
                      dict(meeting="m4", seat="a", leave="declined", phase="initial"),
                      dict(meeting="m4", seat="a", leave="declined", phase="gate")):
            with self.subTest(event):
                self.assertRaises(ValueError, self.send, event)
        state = self.send(dict(meeting="m4"))
        self.assertEqual((state["phase"], state["left"]), ("initial", {}))
        # a pending seat may decline its current round; the repeat is idempotent
        decline = dict(meeting="m4", seat="b", leave="declined", phase="initial")
        self.send(decline)
        self.assertEqual(self.send(decline)["left"]["b"], dict(status="declined", phase="initial"))
        self.assertRaises(ValueError, self.send, dict(decline, phase="challenge"))
        # absent stays chair-confirmed without a round, even for a seat that already answered
        state = self.send(dict(meeting="m4", seat="a", leave="absent"))
        self.assertEqual((state["phase"], state["ended"]), ("async_fallback", "required_left"))
        self.send(dict(meeting="m4", seat="a", leave="absent"))                   # idempotent

    def test_7_planted_nonpositive_rowid_does_not_block_appends(self):
        # Codex re-verification 2: an explicit rowid=-1 row made every later append abort.
        with sqlite3.connect(self.db) as conn:
            for rowid in (-1, 0):
                with self.subTest(rowid), self.assertRaises(sqlite3.DatabaseError):
                    conn.execute("INSERT INTO council_shadow_log(rowid, at, meeting, kind) "
                                 "VALUES (?, 0, 'm', 'planted')", (rowid,))
            self.assertEqual(conn.execute("SELECT count(*) FROM council_shadow_log "
                                          "WHERE rowid <= 0").fetchone()[0], 0)
        self.ingest(self.reply("b", b"B"))                        # normal submit still appends
        self.assertEqual(audit_log(self.db, "m")[-1]["kind"], "submit")

    def test_8_legacy_trigger_and_planted_row_are_migrated(self):
        # A DB created by the previous version: old trigger body and a row already at -1.
        with sqlite3.connect(self.db) as conn:
            conn.execute("DROP TRIGGER council_shadow_log_no_replace_v2")
            conn.execute("DROP TRIGGER council_shadow_log_no_nonpositive")
            conn.execute("CREATE TRIGGER council_shadow_log_no_replace BEFORE INSERT ON "
                         "council_shadow_log WHEN EXISTS (SELECT 1 FROM council_shadow_log "
                         "WHERE rowid = NEW.rowid) BEGIN SELECT RAISE(ABORT, 'append-only'); END")
            conn.execute("INSERT INTO council_shadow_log(rowid, at, meeting, kind) "
                         "VALUES (-1, 0, 'm', 'planted')")
        self.ingest(self.reply("b", b"B"))
        self.assertEqual(audit_log(self.db, "m")[-1]["kind"], "submit")
        with sqlite3.connect(self.db) as conn:                    # REPLACE refusal kept
            for rowid in (-1, conn.execute("SELECT max(rowid) FROM council_shadow_log").fetchone()[0]):
                with self.subTest(rowid), self.assertRaises(sqlite3.DatabaseError):
                    conn.execute("REPLACE INTO council_shadow_log(rowid, at, meeting, kind) "
                                 "VALUES (?, 0, 'm', 'changed')", (rowid,))
