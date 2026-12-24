"""Four-condition council controls, driven by synthetic agents (no network, no real seats)."""
import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing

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

    def rid(self, seat, phase="initial", meeting="m"):
        """Id of the currently open reservation of (seat, phase), or a never-issued id."""
        state = self.send(dict(meeting=meeting))
        return next((r["reservation"] for r in state["budget"]["open"]
                     if (r["seat"], r["phase"]) == (seat, phase)), "rsv-none")

    def settle_open(self, meeting, call):
        return self.send(dict(meeting=meeting, settle=dict(
            call, reservation=self.rid(call["seat"], call["phase"], meeting))))

    def release_open(self, meeting, seat, phase):
        return self.send(dict(meeting=meeting, release=dict(
            seat=seat, phase=phase, reservation=self.rid(seat, phase, meeting))))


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
        return self.settle_open("m", dict(seat=seat, phase=phase, input_tokens=i, output_tokens=o))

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
        self.settle_open("m2", call)
        self.send(dict(meeting="m2", reserve=call))               # retry reservation
        submit = dict(meeting="m2", packet="pk1", phase="initial", seat="a", ref="i-a")
        self.assertRaises(ValueError, self.send, submit)          # retry not settled yet
        self.settle_open("m2", call)
        state = self.send(submit)
        self.assertEqual((state["pending"], state["budget"]["open"]), (["b", "c"], []))
        self.assertRaises(ValueError, self.send, dict(meeting="m2", reserve=call))  # already answered
        # one settled call funds one submission only (a's spare settle cannot pay for b)
        b = dict(call, seat="b")
        self.assertRaises(ValueError, self.send, dict(submit, seat="b", ref="i-b"))
        self.send(dict(meeting="m2", reserve=b))
        self.settle_open("m2", b)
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


class GeminiHardeningAndEvidence(SealedBase):
    """Regressions for Gemini 2026-12-24 audit: orphan sealing, dissent loss, release, anonymize, evidence_ref."""

    def test_1_rejected_ingest_leaves_no_orphan_sealed_file(self):
        fetched = []

        def tracked_fetch(locator):
            fetched.append(locator)
            return self.drop[locator]

        # (a) unbudgeted submission rejected before fetch / store.put
        self.send(dict(meeting="mb", packet="pk1", seats=self.seats, seconds=600, gate=True,
                       budget=dict(max_calls=4, max_input_tokens=4000, max_output_tokens=400)))
        issued_b = {cs.request_event_id("mb", "initial", s) for s in self.seats}
        sig = self.reply("a", b"unbudgeted", caused_by=cs.request_event_id("mb", "initial", "a"))
        with self.assertRaises(ValueError):
            cs.ingest(self.db, self.store, sig, tracked_fetch, chair=CHAIR,
                      meeting="mb", issued=issued_b, clock=lambda: self.now)
        self.assertEqual(fetched, [])
        self.assertFalse(os.path.exists(self.dir + "/sealed/mb"))

        # (b) expired meeting rejected before fetch / store.put
        self.now = 700
        sig_exp = self.reply("a", b"late-answer")
        with self.assertRaises(ValueError):
            cs.ingest(self.db, self.store, sig_exp, tracked_fetch, chair=CHAIR,
                      meeting="m", issued=self.issued, clock=lambda: self.now)
        self.assertEqual(fetched, [])
        self.assertFalse(os.path.exists(self.dir + "/sealed/m"))

        # (c) conflicting digest on an existing submission rejected before sealing the second body
        self.now = 100
        self.send(dict(meeting="mc", packet="pk1", seats=self.seats, seconds=600, gate=True))
        issued_c = {cs.request_event_id("mc", "initial", s) for s in self.seats}
        first = self.reply("a", b"first", caused_by=cs.request_event_id("mc", "initial", "a"))
        cs.ingest(self.db, self.store, first, tracked_fetch, chair=CHAIR,
                  meeting="mc", issued=issued_c, clock=lambda: self.now)
        before_files = sorted(os.listdir(self.dir + "/sealed/mc"))
        conflict = self.reply("a", b"second", event_id="r-a-2",
                              caused_by=cs.request_event_id("mc", "initial", "a"))
        with self.assertRaises(ValueError):
            cs.ingest(self.db, self.store, conflict, tracked_fetch, chair=CHAIR,
                      meeting="mc", issued=issued_c, clock=lambda: self.now)
        self.assertEqual(sorted(os.listdir(self.dir + "/sealed/mc")), before_files)
        self.assertEqual(len(fetched), 1)  # conflict never fetched

    def test_2_challenge_departure_blocks_silent_no_objection_closure(self):
        # All 3 seats submit initial (c may hold minority dissent). Gate escalates.
        # a & b submit no_objection, c departs in challenge -> must NOT silently close as no_objection.
        for s in self.seats:
            self.submit(s)
        self.send(dict(self.m, verdict="escalate", reason="minority-dissent"))
        self.submit("a", "challenge", no_objection=True)
        self.submit("b", "challenge", no_objection=True)
        state = self.send(dict(self.m, seat="c", leave="declined", phase="challenge"))
        self.assertEqual(state["phase"], "final")
        self.assertIsNone(state["ended"])
        self.submit("a", "final", decision="keep")
        state = self.submit("b", "final", decision="defer")
        self.assertEqual((state["phase"], state["ended"]), ("closed", "complete"))

        # Contrast: seat leaving BEFORE initial (never put a position on the table) still allows early close.
        self.send(dict(meeting="m2", packet="pk1", seats=self.seats, seconds=600, gate=True))
        self.send(dict(meeting="m2", seat="c", leave="declined", phase="initial"))
        self.send(dict(meeting="m2", packet="pk1", phase="initial", seat="a", ref="i-a"))
        self.send(dict(meeting="m2", packet="pk1", phase="initial", seat="b", ref="i-b"))
        self.send(dict(meeting="m2", verdict="escalate", reason="split"))
        self.send(dict(meeting="m2", packet="pk1", phase="challenge", seat="a", ref="c-a", no_objection=True))
        state = self.send(dict(meeting="m2", packet="pk1", phase="challenge", seat="b", ref="c-b", no_objection=True))
        self.assertEqual((state["phase"], state["ended"]), ("closed", "no_objection"))

    def test_3_gate_unsettled_reservation_and_release(self):
        self.send(dict(meeting="mg", packet="pk1", seats=self.seats, seconds=600, gate=True,
                       budget=dict(max_calls=4, max_input_tokens=4000, max_output_tokens=400)))
        for s in self.seats:
            call = dict(seat=s, phase="initial", input_tokens=100, output_tokens=20)
            self.send(dict(meeting="mg", reserve=call))
            self.settle_open("mg", call)
            self.send(dict(meeting="mg", packet="pk1", phase="initial", seat=s, ref=f"i-{s}"))
        # Chair reserves a gate call; verdict must wait until settled or released.
        self.send(dict(meeting="mg", reserve=dict(seat="chair", phase="gate", input_tokens=50, output_tokens=10)))
        self.assertRaises(ValueError, self.send, dict(meeting="mg", verdict="async_close", reason="agree"))
        # Release frees budget without burning max_calls and records audit row.
        state = self.release_open("mg", "chair", "gate")
        self.assertEqual(state["budget"]["open"], [])
        self.assertEqual(state["budget"]["used"]["calls"], 3)
        self.assertEqual(audit_log(self.db, "mg")[-1]["kind"], "release")
        # Double release refused; verdict now succeeds.
        self.assertRaises(ValueError, self.release_open, "mg", "chair", "gate")
        state = self.send(dict(meeting="mg", verdict="async_close", reason="agree"))
        self.assertEqual(state["phase"], "async_closed")

        # Released reservation cannot fund a submission; release also allowed after terminal abort.
        self.send(dict(meeting="mr", packet="pk1", seats=self.seats, seconds=600,
                       budget=dict(max_calls=2, max_input_tokens=1000, max_output_tokens=100)))
        self.send(dict(meeting="mr", reserve=dict(seat="a", phase="initial", input_tokens=100, output_tokens=10)))
        self.release_open("mr", "a", "initial")
        self.assertRaises(ValueError, self.send,
                          dict(meeting="mr", packet="pk1", phase="initial", seat="a", ref="i-a"))
        self.send(dict(meeting="mr", reserve=dict(seat="b", phase="initial", input_tokens=100, output_tokens=10)))
        self.send(dict(meeting="mr", command="abort", reason="stop"))
        state = self.release_open("mr", "b", "initial")
        self.assertEqual(state["budget"]["open"], [])
        self.assertEqual(state["budget"]["used"]["calls"], 0)

    def test_4_anonymized_participant_view_and_signal_roundtrip(self):
        from agentinfra.council import participant_view, resolve_alias

        aliases = {"a": "peer-x", "b": "peer-y", "c": "peer-z"}
        self.send(dict(meeting="ma", packet="pk1", seats=self.seats, seconds=600,
                       gate=True, aliases=aliases, require_evidence=True))
        issued = {cs.request_event_id("ma", p, s) for p in ("initial", "challenge", "final") for s in self.seats}
        ingest = lambda sig: cs.ingest(self.db, self.store, sig, self.drop.__getitem__,
                                       chair=CHAIR, meeting="ma", issued=issued, clock=lambda: self.now)

        for s in self.seats:
            state = ingest(self.reply(s, f"init-{s}".encode(),
                                      caused_by=cs.request_event_id("ma", "initial", s)))
        # Open meeting participant_view must mask real seat names and real-seat-prefixed refs
        pv = participant_view(state)
        self.assertNotIn("aliases", pv)
        self.assertEqual(set(pv["published"]["initial"]), {"peer-x", "peer-y", "peer-z"})
        for real in self.seats:
            self.assertNotIn(f'"{real}"', json.dumps(pv))
            self.assertNotIn(f"{real}-initial-", json.dumps(pv))
        self.assertEqual(resolve_alias(state, "peer-y"), "b")

        self.send(dict(meeting="ma", verdict="escalate", reason="split"))
        # Challenge replies cite blind aliases; chair adapter resolves to canonical seats
        ingest(self.reply("a", b"ch-a", "challenge", " reply_to=peer-y",
                          caused_by=cs.request_event_id("ma", "challenge", "a")))
        ingest(self.reply("b", b"ch-b", "challenge", " reply_to=peer-z",
                          caused_by=cs.request_event_id("ma", "challenge", "b")))
        state = ingest(self.reply("c", b"ch-c", "challenge", " no_objection",
                                  caused_by=cs.request_event_id("ma", "challenge", "c")))
        pv_ch = participant_view(state)
        self.assertEqual(pv_ch["published"]["challenge"]["peer-x"]["reply_to"], "peer-y")
        ch_a_masked_ref = pv_ch["published"]["challenge"]["peer-x"]["ref"]
        self.assertTrue(ch_a_masked_ref.startswith("peer-x-challenge-"))

        # Final reply with revise cites the masked challenge ref -> resolved to canonical ref
        fin_b = self.reply("b", b"fin-b", "final", f" decision=revise evidence_ref={ch_a_masked_ref}",
                           caused_by=cs.request_event_id("ma", "final", "b"))
        ingest(fin_b)
        ingest(self.reply("a", b"fin-a", "final", " decision=keep",
                          caused_by=cs.request_event_id("ma", "final", "a")))
        state = ingest(self.reply("c", b"fin-c", "final", " decision=defer",
                                  caused_by=cs.request_event_id("ma", "final", "c")))
        self.assertEqual((state["phase"], state["ended"]), ("closed", "complete"))
        self.assertEqual(state["published"]["final"]["b"]["evidence_ref"],
                         state["published"]["challenge"]["a"]["ref"])
        # Terminal participant_view unmasks seat names and includes aliases for post-mortem audit
        pv_end = participant_view(state)
        self.assertEqual(pv_end["aliases"], aliases)
        self.assertIn("a", pv_end["published"]["final"])
        # Idempotent retry of anonymized final reply still works after close
        self.assertEqual(ingest(fin_b)["phase"], "closed")

        # Auto-generated anonymize avoids colliding with seat-1/seat-2 names
        s_auto = self.send(dict(meeting="ma2", packet="pk1", seats=["seat-1", "seat-2"],
                                seconds=600, anonymize=True))
        self.assertEqual(len(set(s_auto["aliases"].values())), 2)
        self.assertFalse(set(s_auto["aliases"].values()) & {"seat-1", "seat-2", "chair"})
        # Invalid aliases rejected (overlap with seat name or chair)
        for bad in ({"a": "a", "b": "x"}, {"a": "chair", "b": "x"}, {"a": "x", "b": "x"}):
            self.assertRaises(ValueError, self.send,
                              dict(meeting="ma3", packet="pk1", seats=["a", "b"], seconds=600, aliases=bad))

    def test_5_final_evidence_ref_validation_and_require_evidence(self):
        self.send(dict(meeting="me", packet="pk1", seats=self.seats, seconds=600, require_evidence=True))
        for s in self.seats:
            self.send(dict(meeting="me", packet="pk1", phase="initial", seat=s, ref=f"i-{s}"))
        self.send(dict(meeting="me", packet="pk1", phase="challenge", seat="a", ref="c-a", reply_to="b"))
        self.send(dict(meeting="me", packet="pk1", phase="challenge", seat="b", ref="c-b", reply_to="a"))
        self.send(dict(meeting="me", packet="pk1", phase="challenge", seat="c", ref="c-c", no_objection=True))

        # revise / withdraw without evidence_ref refused
        self.assertRaises(ValueError, self.send,
                          dict(meeting="me", packet="pk1", phase="final", seat="a", ref="f-a", decision="revise"))
        self.assertRaises(ValueError, self.send,
                          dict(meeting="me", packet="pk1", phase="final", seat="a", ref="f-a", decision="withdraw"))
        # fabricated ref refused
        self.assertRaises(ValueError, self.send,
                          dict(meeting="me", packet="pk1", phase="final", seat="a", ref="f-a",
                               decision="revise", evidence_ref="not-a-real-ref"))
        # self initial ref refused for revise/withdraw
        self.assertRaises(ValueError, self.send,
                          dict(meeting="me", packet="pk1", phase="final", seat="a", ref="f-a",
                               decision="revise", evidence_ref="i-a"))
        # valid challenge ref accepted; keep/defer allowed without evidence_ref
        self.send(dict(meeting="me", packet="pk1", phase="final", seat="a", ref="f-a",
                       decision="revise", evidence_ref="c-b"))
        self.send(dict(meeting="me", packet="pk1", phase="final", seat="b", ref="f-b",
                       decision="withdraw", evidence_ref="i-c"))
        state = self.send(dict(meeting="me", packet="pk1", phase="final", seat="c", ref="f-c", decision="keep"))
        self.assertEqual((state["phase"], state["ended"]), ("closed", "complete"))
        self.assertEqual(state["published"]["final"]["a"]["evidence_ref"], "c-b")
        self.assertEqual(state["published"]["final"]["b"]["evidence_ref"], "i-c")


class CodexPR26Review(SealedBase):
    """Regressions for the Codex review of PR #26 (2026-12-24)."""

    def sealed(self, meeting):
        path = f"{self.dir}/sealed/{meeting}"
        return sorted(os.listdir(path)) if os.path.exists(path) else []

    def test_1a_expiry_between_check_and_step_removes_new_body(self):
        ticks = iter([699, 699, 700])          # step(view), check pass; final step sees the deadline
        sig = self.reply("a", b"just too late")
        with self.assertRaisesRegex(ValueError, "expired"):
            cs.ingest(self.db, self.store, sig, self.drop.__getitem__, chair=CHAIR, meeting="m",
                      issued=self.issued, clock=lambda: next(ticks))
        self.assertEqual(self.sealed("m"), [])
        self.assertFalse(os.path.exists(self.dir + "/sealed/m"))
        state = self.send(self.m)
        self.assertEqual((state["phase"], state["partial"]), ("expired", {}))

    def test_1b_competing_answer_inside_fetch_leaves_one_body(self):
        first, second = b"answer one", b"answer two"
        inner = self.reply("a", second, event_id="r-a-2")

        def racing_fetch(locator):
            if locator == "drop-a-initial" and not self.sealed("m"):
                self.drop[locator] = second
                self.ingest(inner)                 # competing submission lands first
                self.drop[locator] = first
            return self.drop[locator]

        outer = self.reply("a", first)
        self.drop["drop-a-initial"] = first
        with self.assertRaisesRegex(ValueError, "conflicting"):
            cs.ingest(self.db, self.store, outer, racing_fetch, chair=CHAIR, meeting="m",
                      issued=self.issued, clock=lambda: self.now)
        recorded = cs.issue_ref("a", "initial", sha(second))
        self.assertEqual(self.sealed("m"), [recorded])
        self.assertEqual(self.store.get("m", recorded, sha(second)), second)

    def test_1c_previously_sealed_body_is_never_removed(self):
        body = b"sealed earlier"
        ref = cs.issue_ref("a", "initial", sha(body))
        self.store.put("m", ref, body)          # e.g. left by an earlier crash
        ticks = iter([699, 699, 700])
        with self.assertRaises(ValueError):
            cs.ingest(self.db, self.store, self.reply("a", body), self.drop.__getitem__,
                      chair=CHAIR, meeting="m", issued=self.issued, clock=lambda: next(ticks))
        self.assertEqual(self.sealed("m"), [ref])

    def test_2_stale_release_cannot_erase_a_newer_reservation(self):
        self.send(dict(meeting="mb", packet="pk1", seats=self.seats, seconds=600,
                       budget=dict(max_calls=3, max_input_tokens=1000, max_output_tokens=100)))
        call = dict(seat="a", phase="initial", input_tokens=100, output_tokens=10)
        r1 = self.send(dict(meeting="mb", reserve=call))["budget"]["open"][0]["reservation"]
        stale = dict(meeting="mb", release=dict(seat="a", phase="initial", reservation=r1))
        self.send(stale)
        r2 = self.send(dict(meeting="mb", reserve=call))["budget"]["open"][0]["reservation"]
        self.assertNotEqual(r1, r2)
        state = self.send(stale)                                   # delayed resend: no-op
        self.assertEqual([r["reservation"] for r in state["budget"]["open"]], [r2])
        settle = dict(meeting="mb", settle=dict(call, input_tokens=90, reservation=r2))
        state = self.send(settle)
        self.assertEqual((state["budget"]["used"]["calls"], state["budget"]["open"]), (1, []))
        self.assertEqual(self.send(settle)["budget"]["used"]["calls"], 1)   # resend: no-op
        bad = [dict(call, input_tokens=91, reservation=r2),               # same id, other usage
               dict(call, reservation=r1),                                # released id
               dict(call, seat="b", reservation=r2),                      # other seat's id
               dict(call, reservation="rsv-99"),                          # never issued
               dict(call)]                                                # id missing
        for value in bad:
            with self.subTest(value=value):
                self.assertRaises(ValueError, self.send, dict(meeting="mb", settle=value))
        for value in (dict(seat="a", phase="initial", reservation=r2),   # already settled
                      dict(seat="a", phase="initial")):                   # id missing
            with self.subTest(value=value):
                self.assertRaises(ValueError, self.send, dict(meeting="mb", release=value))
        kinds = [(r["kind"], r["ref"]) for r in audit_log(self.db, "mb")
                 if r["kind"] in ("reserve", "release", "settle")]
        self.assertEqual(kinds, [("reserve", r1), ("release", r1), ("reserve", r2), ("settle", r2)])
        state = self.send(dict(meeting="mb", packet="pk1", phase="initial", seat="a", ref="i-a"))
        self.assertNotIn("a", state["pending"])                          # r2 funds the answer

    def test_2b_legacy_open_reservations_get_ids(self):
        self.send(dict(meeting="ml", packet="pk1", seats=self.seats, seconds=600,
                       budget=dict(max_calls=3, max_input_tokens=1000, max_output_tokens=100)))
        call = dict(seat="a", phase="initial", input_tokens=100, output_tokens=10)
        self.send(dict(meeting="ml", reserve=call))
        with closing(sqlite3.connect(self.db)) as conn, conn:     # rewrite as a pre-id row
            room = json.loads(conn.execute("SELECT body FROM council_shadow_v1 WHERE id='ml'")
                              .fetchone()[0])
            b = room["budget"]
            del b["seq"], b["released"]
            for r in b["open"]:
                del r["id"]
            conn.execute("UPDATE council_shadow_v1 SET body=? WHERE id='ml'", (json.dumps(room),))
        rid = self.rid("a", meeting="ml")
        self.assertRegex(rid, r"^rsv-\d+$")
        self.assertEqual(self.rid("a", meeting="ml"), rid)                 # persisted, stable
        state = self.send(dict(meeting="ml", settle=dict(call, reservation=rid)))
        self.assertEqual(state["budget"]["used"]["calls"], 1)

    def test_3_long_alias_and_seat_names(self):
        from agentinfra.council import NAME_MAX, participant_view
        self.assertEqual(NAME_MAX, 53)
        seats = ["s" * 53, "b"]
        for bad in (dict(seats=["s" * 54, "b"]),
                    dict(seats=["a", "b"], aliases={"a": "x" * 54, "b": "y"})):
            with self.subTest(bad=bad):
                self.assertRaises(ValueError, self.send,
                                  dict(meeting="mz", packet="pk1", seconds=600, **bad))
        aliases = {seats[0]: "x" * 53, "b": "y" * 53}
        self.send(dict(meeting="ml", packet="pk1", seats=seats, seconds=600, aliases=aliases,
                       require_evidence=True))
        issued = {cs.request_event_id("ml", p, s) for p in ("initial", "challenge", "final")
                  for s in seats}

        def go(seat, body, phase, tail=""):
            sig = self.reply(seat, body, phase, tail,
                             caused_by=cs.request_event_id("ml", phase, seat))
            return cs.ingest(self.db, self.store, sig, self.drop.__getitem__, chair=CHAIR,
                             meeting="ml", issued=issued, clock=lambda: self.now)

        go(seats[0], b"i0", "initial")
        go("b", b"ib", "initial")
        go(seats[0], b"c0", "challenge", " reply_to=" + "y" * 53)
        state = go("b", b"cb", "challenge", " reply_to=" + "x" * 53)
        ref = participant_view(state)["published"]["challenge"]["x" * 53]["ref"]
        self.assertGreater(len(ref), 70)
        go("b", b"fb", "final", " decision=revise evidence_ref=" + ref)
        state = go(seats[0], b"f0", "final", " decision=keep")
        self.assertEqual(state["phase"], "closed")
        self.assertEqual(state["published"]["final"]["b"]["evidence_ref"],
                         state["published"]["challenge"][seats[0]]["ref"])

    def test_4_resend_after_abort_in_anonymized_meeting(self):
        aliases = {"a": "peer-x", "b": "peer-y", "c": "peer-z"}
        self.send(dict(meeting="ma", packet="pk1", seats=self.seats, seconds=600, aliases=aliases))
        issued = {cs.request_event_id("ma", p, s) for p in ("initial", "challenge", "final")
                  for s in self.seats}
        go = lambda sig: cs.ingest(self.db, self.store, sig, self.drop.__getitem__, chair=CHAIR,
                                   meeting="ma", issued=issued, clock=lambda: self.now)
        for s in self.seats:
            go(self.reply(s, f"i-{s}".encode(), caused_by=cs.request_event_id("ma", "initial", s)))
        ch = self.reply("a", b"ch-a", "challenge", " reply_to=peer-y",
                        caused_by=cs.request_event_id("ma", "challenge", "a"))
        go(ch)
        self.assertEqual(go(ch)["phase"], "challenge")               # resend while open
        self.send(dict(meeting="ma", command="abort", reason="stop"))
        state = go(ch)                                               # resend after abort
        self.assertEqual(state["phase"], "aborted")
        self.assertEqual(state["partial"]["challenge"]["a"]["reply_to"], "b")
        other = self.reply("a", b"ch-a", "challenge", " reply_to=peer-z", event_id="r-a-x",
                           caused_by=cs.request_event_id("ma", "challenge", "a"))
        self.assertRaisesRegex(ValueError, "aborted, input rejected", go, other)

        # final in progress aborted: a masked evidence_ref still resolves on resend
        self.send(dict(meeting="mf", packet="pk1", seats=["a", "b"], seconds=600,
                       aliases={"a": "peer-x", "b": "peer-y"}))
        issued |= {cs.request_event_id("mf", p, s) for p in ("initial", "challenge", "final")
                   for s in ("a", "b")}
        gf = lambda sig: cs.ingest(self.db, self.store, sig, self.drop.__getitem__, chair=CHAIR,
                                   meeting="mf", issued=issued, clock=lambda: self.now)
        for s, t in (("a", "peer-y"), ("b", "peer-x")):
            gf(self.reply(s, f"fi-{s}".encode(), caused_by=cs.request_event_id("mf", "initial", s)))
        for s, t in (("a", "peer-y"), ("b", "peer-x")):
            state = gf(self.reply(s, f"fc-{s}".encode(), "challenge", " reply_to=" + t,
                                  caused_by=cs.request_event_id("mf", "challenge", s)))
        from agentinfra.council import participant_view
        mref = participant_view(state)["published"]["challenge"]["peer-y"]["ref"]
        fin = self.reply("a", b"ff-a", "final", " decision=revise evidence_ref=" + mref,
                         caused_by=cs.request_event_id("mf", "final", "a"))
        gf(fin)
        self.send(dict(meeting="mf", command="abort"))
        self.assertEqual(gf(fin)["phase"], "aborted")

    def test_5_participant_view_hides_digests_and_body_derived_refs(self):
        from agentinfra.council import participant_view, resolve_participant_ref
        aliases = {"a": "peer-x", "b": "peer-y"}
        refs = []
        for meeting in ("m5", "m6"):                                 # same bodies, two meetings
            self.send(dict(meeting=meeting, packet="pk1", seats=["a", "b"], seconds=600,
                           aliases=aliases))
            issued = {cs.request_event_id(meeting, "initial", s) for s in ("a", "b")}
            for s in ("a", "b"):
                state = cs.ingest(self.db, self.store,
                                  self.reply(s, f"known-{s}".encode(),
                                             caused_by=cs.request_event_id(meeting, "initial", s)),
                                  self.drop.__getitem__, chair=CHAIR, meeting=meeting,
                                  issued=issued, clock=lambda: self.now)
            pv = participant_view(state)
            blob = json.dumps(pv)
            with closing(sqlite3.connect(self.db)) as conn:
                key = json.loads(conn.execute("SELECT body FROM council_shadow_v1 WHERE id=?",
                                              (meeting,)).fetchone()[0])["mask_key"]
            self.assertNotIn(key, json.dumps(state))                 # key never leaves the DB
            for s in ("a", "b"):
                digest = sha(f"known-{s}".encode())
                self.assertNotIn(digest[:16], blob)
                self.assertNotIn("digest", blob)
            entry = pv["published"]["initial"]["peer-x"]
            self.assertEqual(resolve_participant_ref(state, entry["ref"]),
                             state["published"]["initial"]["a"]["ref"])
            refs.append(entry["ref"])
        self.assertNotEqual(refs[0], refs[1])


class CodexPR26Reverify(SealedBase):
    """Regressions for the Codex re-verification of PR #26 (2026-12-24)."""

    def legacy_rewrite(self, meeting, **aliases):
        """Turn a row into its pre-mask_key form (optionally with over-long legacy aliases)."""
        with closing(sqlite3.connect(self.db)) as conn, conn:
            room = json.loads(conn.execute("SELECT body FROM council_shadow_v1 WHERE id=?",
                                           (meeting,)).fetchone()[0])
            room.pop("mask_key", None)
            room.pop("legacy_refs", None)
            room["aliases"].update(aliases)
            conn.execute("UPDATE council_shadow_v1 SET body=? WHERE id=?",
                         (json.dumps(room), meeting))

    def go(self, meeting, seats):
        issued = {cs.request_event_id(meeting, p, s) for p in ("initial", "challenge", "final")
                  for s in seats}

        def send(seat, body, phase, tail="", **over):
            sig = self.reply(seat, body, phase, tail,
                             caused_by=cs.request_event_id(meeting, phase, seat), **over)
            return cs.ingest(self.db, self.store, sig, self.drop.__getitem__, chair=CHAIR,
                             meeting=meeting, issued=issued, clock=lambda: self.now)
        return send

    def test_1_legacy_long_alias_registers_and_keeps_body(self):
        from agentinfra.council import ID, participant_view
        long_a = "x" * 54
        self.send(dict(meeting="ml", packet="pk1", seats=["a", "b"], seconds=600,
                       aliases={"a": "x" * 53, "b": "y"}))
        go = self.go("ml", ["a", "b"])
        go("a", b"ia", "initial")
        go("b", b"ib", "initial")
        go("a", b"ca", "challenge", " reply_to=y")
        self.legacy_rewrite("ml", a=long_a)                 # row as written by 1ba64e5
        state = go("b", b"cb", "challenge", " reply_to=" + long_a)
        ref = cs.issue_ref("b", "challenge", sha(b"cb"))
        self.assertEqual(state["phase"], "final")
        self.assertEqual(state["published"]["challenge"]["b"]["ref"], ref)
        self.assertEqual(self.store.get("ml", ref, sha(b"cb")), b"cb")   # body kept
        pv = participant_view(self.send(dict(meeting="ml")))             # view works again
        for rnd in pv["published"].values():
            for item in rnd.values():
                self.assertTrue(ID.fullmatch(item["ref"]), item["ref"])
        mref = pv["published"]["challenge"][long_a]["ref"]
        go("b", b"fb", "final", " decision=revise evidence_ref=" + mref)
        state = go("a", b"fa", "final", " decision=keep")
        self.assertEqual(state["published"]["final"]["b"]["evidence_ref"],
                         state["published"]["challenge"]["a"]["ref"])
        # long legacy seat names also yield valid, distinct chair refs
        self.assertNotEqual(cs.issue_ref("s" * 60 + "1", "initial", sha(b"z")),
                            cs.issue_ref("s" * 60 + "2", "initial", sha(b"z")))
        self.assertTrue(ID.fullmatch(cs.issue_ref("s" * 79, "challenge", sha(b"z"))))

    def test_2_failure_after_commit_never_deletes_registered_body(self):
        from agentinfra import council
        real = council.step

        def commit_then_fail(db, event, **kw):
            real(db, event, **kw)
            if "ref" in event:
                raise RuntimeError("crash after commit")
            return real(db, dict(meeting=event["meeting"]), **kw)

        council.step = commit_then_fail
        self.addCleanup(setattr, council, "step", real)
        with self.assertRaisesRegex(RuntimeError, "after commit"):
            self.ingest(self.reply("a", b"kept"))
        council.step = real
        ref = cs.issue_ref("a", "initial", sha(b"kept"))
        self.assertEqual(self.store.get("m", ref, sha(b"kept")), b"kept")
        self.assertNotIn("a", self.send(self.m)["pending"])

    def test_3_view_failure_rolls_back_and_removes_body(self):
        from agentinfra import council
        real = council.view
        calls = []

        def failing_view(room):
            calls.append(1)
            if any("a" in rows for rows in room["rounds"].values()):
                raise ValueError("view failed")
            return real(room)

        council.view = failing_view
        self.addCleanup(setattr, council, "view", real)
        with self.assertRaisesRegex(ValueError, "view failed"):
            self.ingest(self.reply("a", b"rolled back"))
        council.view = real
        self.assertTrue(calls)
        self.assertIn("a", self.send(self.m)["pending"])                 # not registered
        self.assertFalse(os.path.exists(self.dir + "/sealed/m"))           # body removed
        self.assertNotIn("submit", [r["kind"] for r in audit_log(self.db, "m")])

    def test_4_legacy_participant_refs_resolve_and_resend_after_abort(self):
        from agentinfra.council import participant_view, resolve_participant_ref
        aliases = {"a": "peer-x", "b": "peer-y", "c": "peer-z"}
        self.send(dict(meeting="mo", packet="pk1", seats=self.seats, seconds=600, aliases=aliases))
        go = self.go("mo", self.seats)
        for s in self.seats:
            go(s, f"i-{s}".encode(), "initial")
        self.legacy_rewrite("mo")                            # meeting migrated mid-way
        old_b = f"peer-y-initial-{sha(b'i-b')[:16]}"         # ref handed out by 1ba64e5
        state = self.send(dict(meeting="mo"))
        self.assertEqual(resolve_participant_ref(state, old_b),
                         state["published"]["initial"]["b"]["ref"])
        self.assertTrue(state["legacy_refs"])
        self.assertNotIn(old_b, json.dumps(participant_view(state)))   # never re-published
        for s, t in (("a", "peer-y"), ("b", "peer-z"), ("c", "peer-x")):
            go(s, f"c-{s}".encode(), "challenge", " reply_to=" + t)
        fin = dict(seat="a", body=b"f-a", phase="final", tail=" decision=revise evidence_ref=" + old_b)
        state = go(fin["seat"], fin["body"], fin["phase"], fin["tail"])
        self.assertEqual(state["phase"], "final")
        self.send(dict(meeting="mo", command="abort"))
        state = go(fin["seat"], fin["body"], fin["phase"], fin["tail"])  # idempotent resend
        self.assertEqual(state["phase"], "aborted")
        self.assertEqual(state["partial"]["final"]["a"]["evidence_ref"],
                         state["published"]["initial"]["b"]["ref"])
        # new-format meetings never accept the digest-derived form
        self.send(dict(meeting="mn", packet="pk1", seats=["a", "b"], seconds=600,
                       aliases={"a": "peer-x", "b": "peer-y"}))
        gn = self.go("mn", ["a", "b"])
        gn("a", b"na", "initial")
        state = gn("b", b"nb", "initial")
        self.assertFalse(state["legacy_refs"])
        self.assertRaisesRegex(ValueError, "unknown participant ref", resolve_participant_ref,
                               state, f"peer-y-initial-{sha(b'nb')[:16]}")


class CodexPR26Reverify2(SealedBase):
    """Regressions for the 2nd Codex re-verification of PR #26 (old DBs with long real seat names)."""
    from agentinfra.council import ID, ROUNDS

    def legacy_meeting(self, meeting, seats):
        """A row as created by 1ba64e5, which accepted seat names up to 80 chars."""
        self.send(dict(meeting=meeting, packet="pk1", seats=["a", "b"], seconds=600))
        with closing(sqlite3.connect(self.db)) as conn, conn:
            room = json.loads(conn.execute("SELECT body FROM council_shadow_v1 WHERE id=?",
                                           (meeting,)).fetchone()[0])
            room["seats"] = list(seats)
            conn.execute("UPDATE council_shadow_v1 SET body=? WHERE id=?",
                         (json.dumps(room), meeting))

    go = CodexPR26Reverify.go

    def test_1_old_long_seat_keeps_its_old_ref_and_resends_idempotently(self):
        long_seat = "x" * 54
        self.legacy_meeting("ol", [long_seat, "b"])
        old_ref = f"{long_seat}-initial-{sha(b'ia')[:16]}"     # 79 chars, as issued by 1ba64e5
        self.assertEqual(len(old_ref), 79)
        # registered by the old version: ref + body as 1ba64e5 sealed it
        self.store._put("ol", old_ref, b"ia")
        self.send(dict(meeting="ol", packet="pk1", phase="initial", seat=long_seat, ref=old_ref,
                       digest=sha(b"ia"), source="r-old"))
        go = self.go("ol", [long_seat, "b"])
        state = go(long_seat, b"ia", "initial")                 # same answer resent on HEAD
        self.assertEqual(state["phase"], "initial")
        self.assertEqual(state["published"], {})
        self.assertEqual(self.store.get("ol", old_ref, sha(b"ia")), b"ia")
        self.send(dict(meeting="ol", command="abort"))
        state = go(long_seat, b"ia", "initial")                 # and again after abort
        self.assertEqual(state["phase"], "aborted")
        self.assertEqual(state["partial"]["initial"][long_seat]["ref"], old_ref)
        # rounds whose old-form ref would exceed 80 chars get a valid shortened ref
        challenge = cs.issue_ref(long_seat, "challenge", sha(b"c"), [long_seat, "b"])
        self.assertTrue(self.ID.fullmatch(challenge))
        self.assertFalse(challenge.startswith(long_seat))

    def test_2_short_name_never_collides_with_another_seat(self):
        from agentinfra import council
        long_seat = "x" * 54
        short_seat = "x" * 36 + ".45f316e10b2c99ab"
        self.assertEqual(council.ref_name(long_seat), short_seat)   # the counterexample
        seats = [long_seat, short_seat]
        self.legacy_meeting("oc", seats)
        go = self.go("oc", seats)
        go(long_seat, b"same", "initial")
        state = go(short_seat, b"same", "initial")
        self.assertEqual(state["phase"], "challenge")               # both registered
        for s in seats:
            self.assertEqual(self.store.get("oc", state["published"]["initial"][s]["ref"],
                                            sha(b"same")), b"same")
        go(long_seat, b"same", "challenge", " reply_to=" + short_seat)
        state = go(short_seat, b"same", "challenge", " reply_to=" + long_seat)
        self.assertEqual(state["phase"], "final")
        refs = [state["published"]["challenge"][s]["ref"] for s in seats]
        self.assertNotEqual(refs[0], refs[1])
        self.assertTrue(all(self.ID.fullmatch(r) for r in refs))
        self.assertNotEqual(council.ref_name(long_seat, seats), short_seat)
        for phase in self.ROUNDS:
            self.assertNotEqual(cs.issue_ref(long_seat, phase, sha(b"same"), seats),
                                cs.issue_ref(short_seat, phase, sha(b"same"), seats))
        # stable: same short names on every call, independent of seat order
        self.assertEqual(council.ref_name(long_seat, seats),
                         council.ref_name(long_seat, list(reversed(seats))))

    def test_3_short_names_are_unique_among_many_long_names(self):
        from agentinfra import council
        names = ["s" * 60 + str(i) for i in range(5)]
        names.append(council.ref_name(names[0]))                     # pre-image of a short name
        shorts = council._short_names(names)
        self.assertEqual(len(set(shorts.values())), len(shorts))
        self.assertFalse(set(shorts.values()) & set(names))
        self.assertTrue(all(len(v) == council.NAME_MAX for v in shorts.values()))
