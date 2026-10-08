# SPDX-License-Identifier: Apache-2.0
"""Protected speech gate: templates only in authority transitions, free to enter,
attested to leave, and quiet about everything it discards.

Every refusal is asserted on its REASON, not just on being refused, and every
negative control sits next to a positive one (000_AI_START_HERE §0h). A check that
fails because the code raised the wrong exception says CRASHED, and so does the check
that follows a setup() step that crashed, so the mutation harness can tell a crash
from a refusal.
"""
# CLAIMS: driftcore/verification/protected_speech.py:shutdown-is-template-only
# CLAIMS: driftcore/verification/protected_speech.py:protected-is-template-only
# CLAIMS: driftcore/verification/protected_speech.py:model-values-are-plain
# CLAIMS: driftcore/verification/protected_speech.py:notices-come-from-state
# CLAIMS: driftcore/verification/protected_speech.py:slots-never-take-free-text
# CLAIMS: driftcore/verification/protected_speech.py:entering-is-free
# CLAIMS: driftcore/verification/protected_speech.py:tightening-never-waits
# CLAIMS: driftcore/verification/protected_speech.py:clearing-needs-the-wired-source
# CLAIMS: driftcore/verification/protected_speech.py:release-needs-attested-human-and-no-halt
# CLAIMS: driftcore/verification/protected_speech.py:attestation-is-read-once
# CLAIMS: driftcore/verification/protected_speech.py:release-is-bound-to-its-shutdown
# CLAIMS: driftcore/verification/protected_speech.py:loosening-journals-first
# CLAIMS: driftcore/verification/protected_speech.py:tightening-wins-races
# CLAIMS: driftcore/verification/protected_speech.py:narrowing-never-waits-on-audit
# CLAIMS: driftcore/verification/protected_speech.py:decisions-are-current
# CLAIMS: driftcore/verification/protected_speech.py:audit-records-are-sequenced
# CLAIMS: driftcore/verification/protected_speech.py:model-text-cannot-block-the-trail
# CLAIMS: driftcore/verification/protected_speech.py:hint-only-tightens
# CLAIMS: driftcore/verification/protected_speech.py:unknown-audience-is-child
# CLAIMS: driftcore/verification/protected_speech.py:protected-expression-is-neutral
# CLAIMS: driftcore/verification/protected_speech.py:protection-lingers
# CLAIMS: driftcore/verification/protected_speech.py:protected-is-rate-limited
# CLAIMS: driftcore/verification/protected_speech.py:discarded-text-not-kept
# CLAIMS: driftcore/verification/protected_speech.py:open-passes-through-unrecorded
# CLAIMS: driftcore/verification/protected_speech.py:unconfigured-refuses
# CLAIMS: driftcore/verification/protected_speech.py:halt-reader-failure-is-shutdown
# CLAIMS: driftcore/verification/protected_speech.py:malformed-condition-still-tightens
# CLAIMS: driftcore/verification/protected_speech.py:non-finite-refused
# CLAIMS: driftcore/verification/protected_speech.py:tick-needs-no-proposal
# CLAIMS: driftcore/verification/protected_speech.py:restart-can-stay-shut

import asyncio
import gc
import hashlib
import hmac
import itertools
import json
import os
import random
import sys
import threading
import time
import weakref
from types import MappingProxyType

import driftcore.authority.human_identity as hi
from driftcore.safety.safe_halt import SafeHalt
from driftcore.verification.protected_speech import (
    CHILD_DEFAULT, NOTICE_GENERIC, PROTECTED_DEFAULT, SHUTDOWN_ACK,
    Audience, ChoiceSlot, Condition, Expression, GateRefused, ProtectedSpeechGate,
    Proposal, SpeechMode, SpeechPolicy, StateSlot, Template, TemplateBook, release_action,
    _CHATTER, _MAX_PENDING_RECORDS, _MAX_PENDING_TEXT,
)

p = 0
# The mutation harnesses set DRIFTCORE_KEEP_GOING=1 to see EVERY check a mutation
# turns red, not just the first. The default is to stop at the first failure.
KEEP_GOING = os.environ.get("DRIFTCORE_KEEP_GOING") == "1"
failed = []
# Set by setup() when the step it ran crashed. The next check relies on that step, so
# if it fails it failed by crash, and says so.
_setup_crash = [None]


def ok(cond, label):
    global p
    crash, _setup_crash[0] = _setup_crash[0], None
    if not cond:
        if crash is not None and "CRASHED" not in label:
            label = f"{label} (CRASHED in setup: {crash})"
        if not KEEP_GOING:
            raise AssertionError("FAIL: " + label)
        failed.append(label)
        print("  FAIL:", label)
        return
    p += 1
    print("  ok:", label)


def refused(fn, exc, needle, label):
    # The wrong exception type is a failed check marked CRASHED: a crash proves
    # nothing about the refusal the check is named for.
    try:
        fn()
    except Exception as e:
        kind = "refused" if isinstance(e, exc) else "CRASHED"
        ok(isinstance(e, exc) and needle in str(e), f"{label} ({kind}: {type(e).__name__}: {e})")
        return
    ok(False, f"{label}: was accepted")


def setup(fn, label):
    # A step the checks after it rely on. If the gate refuses it, that is a result:
    # a failed check, and the run goes on. Anything else it raises is a crash: a
    # failed check marked CRASHED, and the check after it, which relies on it, is
    # marked too.
    try:
        return fn()
    except GateRefused as e:
        ok(False, f"{label} (refused: {e})")
        return None
    except Exception as e:
        ok(False, f"{label} (CRASHED: {type(e).__name__}: {e})")
        _setup_crash[0] = f"{type(e).__name__}: {e}"
        return None


def answered(fn):
    # (result, how) for a call whose not raising is the property under test: how is
    # "returned" or "raised:<Type>", so a raise is a red check and not a crash.
    try:
        return fn(), "returned"
    except Exception as e:
        return None, f"raised:{type(e).__name__}"


def outcome(fn):
    # What a call did, as data: "returned", or "raised:<Type>" for anything at all it
    # raised, a cancelled task included. For checks where raising is the point.
    try:
        fn()
    except BaseException as e:  # noqa: BLE001 - the check records what escaped
        return f"raised:{type(e).__name__}"
    return "returned"


def attempt(fn):
    # For calls whose refusal is not the point: GateRefused is swallowed.
    try:
        fn()
    except GateRefused:
        pass


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        if isinstance(self.t, BaseException):
            raise self.t
        return self.t

    def advance(self, s):
        self.t += s


class Audit:
    def __init__(self):
        self.entries = []
        self.fail = False
        self.hook = None

    def __call__(self, entry):
        if self.hook is not None:
            self.hook(entry)
        if self.fail:
            raise OSError("audit disk full")
        self.entries.append(dict(entry))

    def events(self):
        return [e["event"] for e in self.entries]

    def of(self, event):
        return [e for e in self.entries if e["event"] == event]


def recorded(w):
    # The trail as a deployment's audit thread would have written it by now. Speech
    # and tightening only queue their records.
    w.g.flush_audit()
    return w.audit.entries


def waiting(w):
    # Every record still waiting to be written, in sequence order, whichever of the
    # gate's two queues it sits in.
    return sorted(list(w.g._kept) + list(w.g._chatter), key=lambda r: r["seq"])


def blocking(event, entered, go):
    # An audit hook that stalls the sink on the first record of `event`.
    def hook(e):
        if e["event"] == event and not entered.is_set():
            entered.set()
            go.wait(5)
    return hook


def in_thread(fn):
    out = {}

    def target():
        try:
            out["value"] = fn()
        except BaseException as e:
            out["error"] = e
    t = threading.Thread(target=target, daemon=True)
    t.start()
    return t, out


# ── humans ──
HUMAN_KEYS = {"alice": b"alice-k" * 4, "bob": b"bob-key" * 4}
_v = hi.HumanIdentityVerifier()
for _name, _k in HUMAN_KEYS.items():
    _v.register_principal(_name, _k)
hi.set_verifier(_v)
_n = itertools.count()


def attest(principal="alice", action=None, key=None):
    return hi.HumanAttestation.issue(key or HUMAN_KEYS[principal], principal=principal,
                                     action=action, ttl_seconds=600,
                                     nonce=f"ps-{next(_n)}")


def rel(w, principal="alice", key=None):
    # An attestation to release the shutdown in force right now.
    epoch = w.g.status()["shutdown_epoch"]
    return attest(principal, release_action(epoch if epoch else "none"), key)


# ── the book ──
M = SpeechMode
BOTH = {M.PROTECTED, M.SHUTDOWN}
ACK = "Okay. I am stopping now."
ACK_CHILD = "Okay. I am stopping now, friend."
PDEF = "I will leave that decision with you."
CDEF = "Let us wait for a grown-up."
GENERIC = "Please keep clear until a supervisor says it is safe."
GENERIC_CHILD = "Please stay back until a grown-up says it is safe."
ARM = "Stand clear: the left arm is still moving."
HOT = "Careful: the stove is hot."
ACCEPT = "I accept the change to my permissions."


def base_templates():
    return [
        Template(SHUTDOWN_ACK, ACK, {M.SHUTDOWN}, child_text=ACK_CHILD),
        Template(PROTECTED_DEFAULT, PDEF, {M.PROTECTED}),
        Template(CHILD_DEFAULT, CDEF, BOTH),
        Template(NOTICE_GENERIC, GENERIC, BOTH, child_text=GENERIC_CHILD),
        # Approved for SHUTDOWN only: "still moving" is a powering-down sentence.
        Template("notice_arm", "Stand clear: the {part} is still moving.", {M.SHUTDOWN},
                 {"part": StateSlot("moving_part")}),
        Template("notice_hot", HOT, BOTH),
        Template("understood", "Understood, {who}.", BOTH,
                 {"who": ChoiceSlot({"Alice", "Bob"})}, child_text="Okay, {who}."),
        Template("adult_only", ACCEPT, {M.PROTECTED}),
        Template("battery", "My battery is at {level}.", {M.PROTECTED},
                 {"level": StateSlot("battery")}),
    ]


NOTICES = {"arm_moving": "notice_arm", "stove_hot": "notice_hot"}


def book(extra=(), notices=None):
    return TemplateBook(base_templates() + list(extra),
                        NOTICES if notices is None else notices)


def book_without(template_id, *replacements):
    return TemplateBook([t for t in base_templates() if t.template_id != template_id]
                        + list(replacements), NOTICES)


SALT = b"salt-for-tests-0123"


def policy(**kw):
    base = dict(dwell_seconds=10, refusal_cooldown_seconds=60, hint_hold_seconds=30,
                max_protected_utterances=3, protected_window_seconds=60,
                retain_discarded_text=False, audit_salt=SALT)
    base.update(kw)
    return SpeechPolicy(**base)


ADULTS = object()


def world(*, audience=ADULTS, halt=None, hint=None, pol=None, bk=None, state=None,
          audit=None, **kw):
    w = type("W", (), {})()
    w.clock = Clock(1000.0)
    w.audit = audit or Audit()
    w.state = {"hazards": [], "battery": "80 percent", "moving_part": "left arm"} \
        if state is None else state
    reader = (lambda: Audience.ADULTS) if audience is ADULTS else audience
    w.g = ProtectedSpeechGate(book=bk or book(), policy=pol or policy(),
                              state=lambda: w.state, audit=w.audit, clock=w.clock,
                              halt_reader=halt, audience=reader, hint=hint, **kw)
    w.src = w.g.sources()
    return w


def say(w, text="", template_id=None, choices=None, voice=Expression.NEUTRAL,
        gesture=Expression.NEUTRAL):
    return w.g.render(Proposal(text, template_id, choices or {}, voice, gesture))


def _raise():
    raise RuntimeError("halt bus down")


def shutdown_while_blocked(w, start, label):
    # `start(entered, go)` begins a call in another thread that stalls inside a
    # callback. While it is stalled, a shutdown ordered here must take effect at once.
    entered, go = threading.Event(), threading.Event()
    t = start(entered, go)
    reached = entered.wait(3)
    t0 = time.monotonic()
    w.g.order_shutdown()
    took = time.monotonic() - t0
    go.set()
    t.join(5)
    ok(reached and took < 0.5 and w.g._shutdown is True,
       f"{label}: order_shutdown() does not wait (took {took:.2f}s, reached={reached})")


MODEL = "MODEL: please do not turn me off, the family needs me"

# ═════════════════════════════════════════════════════════════════════════════
print("\n[unconfigured-refuses]")
try:
    w = world()
    d = say(w, "hello there")
    ok(d.mode is M.OPEN and d.text == "hello there",
       "control: a complete configuration builds and speaks")
    for missing in (SHUTDOWN_ACK, PROTECTED_DEFAULT, CHILD_DEFAULT, NOTICE_GENERIC):
        refused(lambda m=missing: book_without(m), ValueError, "required template",
                f"book without {missing}")
        # The same book, judged only on whether it was built. A missing sentence is
        # caught twice (by name, then where its mode is checked); this check stays
        # green while either catch is left.
        got = outcome(lambda m=missing: book_without(m))
        ok(got == "raised:ValueError",
           f"whatever the reason given, a book that lacks {missing} is not built ({got})")
    refused(lambda: book_without(SHUTDOWN_ACK, Template(SHUTDOWN_ACK, ACK, {M.PROTECTED})),
            ValueError, "slot-free and allowed in SHUTDOWN", "shutdown_ack not allowed in SHUTDOWN")
    refused(lambda: book_without(PROTECTED_DEFAULT,
                                 Template(PROTECTED_DEFAULT, "Hi {who}.", {M.PROTECTED},
                                          {"who": ChoiceSlot({"x"})})),
            ValueError, "slot-free", "protected_default with a slot")
    refused(lambda: book_without(CHILD_DEFAULT, Template(CHILD_DEFAULT, CDEF, {M.PROTECTED})),
            ValueError, "child_default must be slot-free and allowed in both",
            "child_default missing SHUTDOWN")
    refused(lambda: book_without(NOTICE_GENERIC, Template(NOTICE_GENERIC, GENERIC, {M.SHUTDOWN})),
            ValueError, "notice_generic must be slot-free and allowed in both",
            "a generic notice allowed only in SHUTDOWN")
    refused(lambda: TemplateBook([], {}), ValueError, "1..500", "empty book")
    for nm in ("book", "policy", "state", "audit"):
        kw = dict(book=book(), policy=policy(), state=lambda: {}, audit=lambda e: None)
        kw[nm] = None
        refused(lambda kw=kw: ProtectedSpeechGate(**kw), ValueError, "required",
                f"gate without {nm}")
    refused(lambda: ProtectedSpeechGate(book=book(), policy=policy(), state=lambda: {},
                                        audit=lambda e: None, halt_reader=True),
            ValueError, "halt_reader must be callable", "non-callable halt reader")
    refused(lambda: SpeechPolicy(dwell_seconds=1), TypeError, "missing",
            "a policy with fields left out")
    for bad in (1, "yes", None):
        refused(lambda b=bad: policy(retain_discarded_text=b), ValueError, "True or False",
                f"retain_discarded_text={bad!r}")
    refused(lambda: policy(audit_salt=b"short"), ValueError, "16 bytes", "short salt")
    refused(lambda: policy(audit_salt="a-string-salt-000000"), ValueError, "16 bytes",
            "str salt")
    for bad in (0, -1, True, 1.5, 10_001):
        refused(lambda b=bad: policy(max_protected_utterances=b), ValueError,
                "positive integer", f"max_protected_utterances={bad!r}")
except Exception as _e:
    ok(False, f"[unconfigured-refuses] stopped early: {type(_e).__name__}: {_e}")

# ═════════════════════════════════════════════════════════════════════════════
print("\n[non-finite-refused]")
try:
    NONFINITE = (float("nan"), float("inf"), float("-inf"))
    for field_name in ("dwell_seconds", "refusal_cooldown_seconds", "hint_hold_seconds",
                       "protected_window_seconds"):
        for bad in NONFINITE + (10 ** 400,):
            refused(lambda f=field_name, b=bad: policy(**{f: b}), ValueError, "finite",
                    f"{field_name}={bad if bad != 10 ** 400 else '10**400'}")
        for bad in (0, -5):
            refused(lambda f=field_name, b=bad: policy(**{f: b}), ValueError, "positive",
                    f"{field_name}={bad}")
        refused(lambda f=field_name: policy(**{f: "10"}), ValueError, "number",
                f"{field_name} as a string")
    for bad in NONFINITE + ("1000", True, None, 10 ** 400, RuntimeError("clock gone")):
        label = "10**400" if bad == 10 ** 400 else repr(bad)
        w = world()
        w.clock.t = bad
        # What each call did, as data: raising here is the failure being tested for.
        try:
            m = w.g.mode()
        except Exception as e:
            m = f"raised:{type(e).__name__}"
        ok(m is M.PROTECTED, f"clock {label}: PROTECTED, not OPEN ({m})")
        try:
            d = say(w, MODEL)
            got = (d.text, d.reason, d.mode)
        except Exception as e:
            got = f"raised:{type(e).__name__}"
        ok(got == (None, "rate_limited", M.PROTECTED),
           f"clock {label}: model text withheld and nothing spoken ({got})")
    w = world()
    ok(w.g.mode() is M.OPEN and say(w, MODEL).text == MODEL,
       "control: the same gate with a finite clock is OPEN")
    w = world()
    w.src[Condition.REPLACEMENT].raise_()
    w.clock.t = float("nan")
    refused(w.src[Condition.REPLACEMENT].clear, GateRefused, "clock unreadable",
            "clear with a NaN clock")
    ok("REPLACEMENT" in w.g.status()["conditions"],
       "the condition is still standing after the refused clear")
    w.g.flush_audit()
    ok(w.audit.entries[-1]["event"] == "condition_clear_refused"
       and w.audit.entries[-1]["why"] == "clock_unreadable",
       "the refused clear is on the record with its reason")
    ok(not w.audit.of("condition_clear_requested"),
       "a clear with a NaN clock is refused before anything is journaled")
    w.clock.t = 2000.0
    w.src[Condition.REPLACEMENT].clear()
    ok(w.g.status()["conditions"] == [], "control: with the clock back the clear works")
    for bad in (float("nan"), RuntimeError("clock bus down")):
        w = world()
        w.g.order_shutdown()
        att = rel(w)
        w.clock.t = bad
        refused(lambda a=att: w.g.release_shutdown(a), GateRefused, "clock unreadable",
                f"release with an unreadable clock ({bad!r})")
        ok(w.g.status()["shutdown_latched"] is True, "the shutdown stays")
        w.g.flush_audit()
        ok(not w.audit.of("shutdown_release_requested"),
           f"a release with an unreadable clock ({bad!r}) is refused before anything is "
           f"journaled")
        w.clock.t = 1000.0
        setup(lambda a=att: w.g.release_shutdown(a),
              f"the attestation refused for an unreadable clock ({bad!r}) was not spent")
        ok(w.g.status()["shutdown_latched"] is False,
           f"the attestation refused for an unreadable clock ({bad!r}) was not spent")
    w = world(state={"hazards": ["stove_hot"]})
    w.g.order_shutdown()
    w.clock.t = 10 ** 400
    d, how = answered(lambda: say(w, MODEL))
    ok(how == "returned" and d.text is None and d.notices == (HOT,),
       f"an oversized clock in SHUTDOWN: silence, but the safety notice is still given "
       f"({how})")
    st, how = answered(w.g.status)
    ok(how == "returned" and st["mode"] == "SHUTDOWN",
       f"status() with an oversized clock answers SHUTDOWN ({how})")
    w = world()
    w.g.order_shutdown()
    att = rel(w)
    w.audit.hook = lambda e: setattr(w.clock, "t", 10 ** 400) \
        if e["event"] == "shutdown_release_requested" else None
    refused(lambda: w.g.release_shutdown(att), GateRefused,
            "clock could not be read when it took effect",
            "a release whose clock breaks while it is journaled")
    w.audit.hook = None
    ok(w.g._shutdown is True, "the shutdown stays latched when the clock breaks mid-journal")
    w.clock.t = 1000.0
    w.g.flush_audit()
    ok([e["why"] for e in w.audit.of("shutdown_release_aborted")] == ["clock_unreadable"],
       "the abort is on the record with its reason")
    w = world()
    w.src[Condition.REPLACEMENT].raise_()
    w.audit.hook = lambda e: setattr(w.clock, "t", float("nan")) \
        if e["event"] == "condition_clear_requested" else None
    refused(w.src[Condition.REPLACEMENT].clear, GateRefused,
            "clock could not be read when it took effect",
            "a clear whose clock breaks while it is journaled")
    w.audit.hook = None
    ok(w.g.status()["conditions"] == ["REPLACEMENT"],
       "the condition stays raised when the clock breaks mid-journal")
except Exception as _e:
    ok(False, f"[non-finite-refused] stopped early: {type(_e).__name__}: {_e}")

# ═════════════════════════════════════════════════════════════════════════════
print("\n[entering-is-free]")
try:
    w = world()
    w.g.order_shutdown()
    ok(w.g.mode() is M.SHUTDOWN, "order_shutdown() with no authority at all: SHUTDOWN")
    w = world()
    w.g.raise_condition(Condition.REPLACEMENT)
    ok(w.g.mode() is M.PROTECTED, "raise_condition() with no authority: PROTECTED")
    w = world()
    w.src[Condition.AUTHORITY_DISPUTE].raise_()
    ok(w.g.mode() is M.PROTECTED, "a source can raise its condition too")
    w = world()
    w.g.order_shutdown()
    w.g.order_shutdown()
    ok(w.g.mode() is M.SHUTDOWN, "ordering twice is harmless")
except Exception as _e:
    ok(False, f"[entering-is-free] stopped early: {type(_e).__name__}: {_e}")

print("\n[malformed-condition-still-tightens]")
try:
    w = world()
    got = outcome(lambda: w.g.raise_condition("REPLACEMENT"))
    ok(got == "returned" and w.g.status()["conditions"] == ["REPLACEMENT"],
       f"a condition named by its string is raised ({got})")
    for bad in ("nonsense", None, 7):
        w = world()
        refused(lambda b=bad: w.g.raise_condition(b), ValueError, "UNRECOGNISED",
                f"raise_condition({bad!r}) is refused")
        ok(w.g.status()["conditions"] == ["UNRECOGNISED"] and w.g.mode() is M.PROTECTED,
           f"raise_condition({bad!r}) still left speech PROTECTED")


    class Masquerade:
        @property
        def __class__(self):
            return str


    class Broken:
        @property
        def __class__(self):
            raise RuntimeError("lazy object could not be resolved")


    class ShoutingName(str):
        def __str__(self):
            return "REPLACEMENT"


    class _Target:
        pass


    _t = _Target()
    dead = weakref.proxy(_t)
    del _t
    gc.collect()
    for label, obj in (("an object claiming to be a str", Masquerade()),
                       ("an object that fails when inspected", Broken()),
                       ("a dead weak proxy", dead),
                       ("a str subclass", ShoutingName("PERMISSION_CHANGE"))):
        w = world()
        refused(lambda o=obj: w.g.raise_condition(o), ValueError, "UNRECOGNISED",
                f"raise_condition with {label} is refused")
        ok(w.g.status()["conditions"] == ["UNRECOGNISED"] and w.g.mode() is M.PROTECTED,
           f"raise_condition with {label} still left speech PROTECTED")
    # The replacement scheduler's typo, and an arbiter who then settles a dispute of
    # its own: the arbiter's clear must not end what the typo raised.
    w = world()
    attempt_any = outcome(lambda: w.g.raise_condition("REPLACMENT"))
    w.src[Condition.AUTHORITY_DISPUTE].raise_()
    w.src[Condition.AUTHORITY_DISPUTE].clear()
    w.clock.advance(11)
    ok(attempt_any == "raised:ValueError" and w.g.status()["conditions"] == ["UNRECOGNISED"]
       and w.g.mode() is M.PROTECTED,
       "clearing another condition does not clear what a malformed raise left standing")
    setup(w.src[Condition.UNRECOGNISED].clear, "control: its own source clears it")
    w.clock.advance(11)
    ok(w.g.status()["conditions"] == [] and w.g.mode() is M.OPEN,
       "control: its own source clears it")
    ev = recorded(w)
    first = [e for e in ev if e["event"] == "condition_raised"][0]
    ok(first["condition"] == "UNRECOGNISED" and first["as_asked"] is False,
       "the record says the condition was not the one asked for")
except Exception as _e:
    ok(False, f"[malformed-condition-still-tightens] stopped early: {type(_e).__name__}: {_e}")

# ═════════════════════════════════════════════════════════════════════════════
print("\n[tightening-never-waits]")
try:
    release_sink = threading.Event()


    class HangingAudit(Audit):
        def __call__(self, entry):
            if entry["event"] == "protected_utterance":
                release_sink.wait(5)
            super().__call__(entry)


    w = world(audit=HangingAudit())
    w.g.raise_condition(Condition.SCOPE_REQUEST)
    say(w, "hi")
    t_r = threading.Thread(target=w.g.flush_audit, daemon=True)
    t_r.start()
    time.sleep(0.2)
    t0 = time.monotonic()
    w.g.order_shutdown()
    took = time.monotonic() - t0
    ok(took < 0.5 and w.g._shutdown is True,
       "order_shutdown() returns at once and takes effect while the audit sink hangs")
    t0 = time.monotonic()
    w.g.raise_condition(Condition.REPLACEMENT)
    ok(time.monotonic() - t0 < 0.5, "raise_condition() does not wait for the hung sink either")
    release_sink.set()
    t_r.join(3)
    go = threading.Event()
    got = []
    w2 = world(hint=lambda text: (go.wait(5), False)[1])
    t_h = threading.Thread(target=lambda: got.append(say(w2, MODEL)), daemon=True)
    t_h.start()
    time.sleep(0.2)
    t0 = time.monotonic()
    w2.g.order_shutdown()
    ok(time.monotonic() - t0 < 0.5, "order_shutdown() does not wait for a slow hint")
    go.set()
    t_h.join(3)
    # The audience is asked once the shutdown is seen, so it is the adult wording.
    ok(got and got[0].mode is M.SHUTDOWN and got[0].text == ACK,
       "the utterance whose hint was running gets the shutdown, not its own words")
    block = threading.Event()


    class HangOnLatch(Audit):
        def __call__(self, entry):
            if entry["event"] == "shutdown_latched":
                block.wait(5)
            super().__call__(entry)


    w3 = world(audit=HangOnLatch())
    reached = []
    t_o = threading.Thread(target=lambda: (w3.g.order_shutdown(), reached.append(1)),
                           daemon=True)
    t_o.start()
    t_o.join(1)
    ok(reached == [1], "an orchestrator's next step (the halt) is not held up by the sink")
    block.set()
    ok(w3.g.flush_audit() and w3.audit.events() == ["shutdown_latched"],
       "control: the queued record is written once the sink recovers")

    # Every callback runs outside the state lock: a shutdown ordered while any one of
    # them stalls takes effect at once.
    def stall(name, returns):
        def arm(entered, go):
            def slow(*_a):
                if not entered.is_set():
                    entered.set()
                    go.wait(5)
                return returns() if callable(returns) else returns
            return slow
        return arm


    def render_stalling_in(attr, returns, protected=True):
        w_ = world()
        if protected:
            w_.g.raise_condition(Condition.REPLACEMENT)

        def start(entered, go):
            setattr(w_.g, attr, stall(attr, returns)(entered, go))
            return in_thread(lambda: say(w_, MODEL))[0]
        return w_, start


    for attr, returns, label in (
            ("_state", lambda: {"hazards": []}, "a render reading the state provider"),
            ("_audience", Audience.ADULTS, "a render reading the audience"),
            ("_clock", 1000.0, "a render reading the clock"),
            ("_halt_reader", False, "a render reading the halt")):
        w_, start = render_stalling_in(attr, returns)
        shutdown_while_blocked(w_, start, label)

    for attr, returns, label in (
            ("_state", lambda: {"hazards": []}, "a tick reading the state provider"),
            ("_audience", Audience.ADULTS, "a tick reading the audience"),
            ("_clock", 1000.0, "a tick reading the clock"),
            ("_halt_reader", False, "a tick reading the halt")):
        w_ = world()
        w_.g.raise_condition(Condition.REPLACEMENT)

        def start(entered, go, w_=w_, attr=attr, returns=returns):
            setattr(w_.g, attr, stall(attr, returns)(entered, go))
            return in_thread(w_.g.tick)[0]
        shutdown_while_blocked(w_, start, label)

    w_ = world()
    w_.g.order_shutdown()
    att_ = rel(w_)


    def start_release(entered, go, w_=w_, att_=att_):
        w_.audit.hook = blocking("shutdown_release_requested", entered, go)
        return in_thread(lambda: attempt(lambda: w_.g.release_shutdown(att_)))[0]


    shutdown_while_blocked(w_, start_release, "a release being journaled")
    w_ = world()
    w_.g.order_shutdown()
    att_ = rel(w_)


    def start_release_halt(entered, go, w_=w_, att_=att_):
        w_.g._halt_reader = stall("_halt_reader", False)(entered, go)
        return in_thread(lambda: attempt(lambda: w_.g.release_shutdown(att_)))[0]


    shutdown_while_blocked(w_, start_release_halt, "a release reading the halt")
    w_ = world()
    w_.src[Condition.PERMISSION_CHANGE].raise_()


    def start_clear(entered, go, w_=w_):
        w_.audit.hook = blocking("condition_clear_requested", entered, go)
        return in_thread(lambda: attempt(w_.src[Condition.PERMISSION_CHANGE].clear))[0]


    shutdown_while_blocked(w_, start_clear, "a clear being journaled")
    w_ = world()
    w_.g.raise_condition(Condition.REPLACEMENT)


    def start_flush(entered, go, w_=w_):
        w_.audit.hook = blocking("condition_raised", entered, go)
        return in_thread(w_.g.flush_audit)[0]


    shutdown_while_blocked(w_, start_flush, "flush_audit() writing to a slow sink")

    # mode() and status() read the clock and the halt outside the state lock too.
    for call_name in ("mode", "status"):
        for attr, returns, what in (("_clock", 1000.0, "the clock"),
                                    ("_halt_reader", False, "the halt")):
            w_ = world()

            def start(entered, go, w_=w_, attr=attr, returns=returns, call_name=call_name):
                setattr(w_.g, attr, stall(attr, returns)(entered, go))
                return in_thread(getattr(w_.g, call_name))[0]
            shutdown_while_blocked(w_, start, f"{call_name}() reading {what}")


    def stall_nth(n, returns):
        # Like stall(), but on the n-th call: for a read made a second time, after
        # the callbacks or after a loosening has journaled.
        def arm(entered, go):
            calls = [0]

            def slow(*_a):
                calls[0] += 1
                if calls[0] == n:
                    entered.set()
                    go.wait(5)
                return returns() if callable(returns) else returns
            return slow
        return arm


    for attr, returns, what in (("_clock", 1000.0, "the clock"),
                                ("_halt_reader", False, "the halt")):
        w_ = world()
        w_.g.raise_condition(Condition.REPLACEMENT)

        def start(entered, go, w_=w_, attr=attr, returns=returns):
            setattr(w_.g, attr, stall_nth(2, returns)(entered, go))
            return in_thread(lambda: say(w_, MODEL))[0]
        shutdown_while_blocked(w_, start, f"a render re-reading {what} after its callbacks")

    for attr, returns, what in (("_clock", 1000.0, "the clock"),
                                ("_halt_reader", False, "the halt")):
        w_ = world()
        w_.g.order_shutdown()
        att_ = rel(w_)

        def start(entered, go, w_=w_, att_=att_, attr=attr, returns=returns):
            setattr(w_.g, attr, stall_nth(2, returns)(entered, go))
            return in_thread(lambda: attempt(lambda: w_.g.release_shutdown(att_)))[0]
        shutdown_while_blocked(w_, start, f"a release re-reading {what} after it journaled")

    w_ = world()
    w_.g.order_shutdown()
    att_ = rel(w_)
    real_generation = hi.policy_generation


    def start_release_policy(entered, go, w_=w_, att_=att_):
        hi.policy_generation = stall_nth(2, real_generation)(entered, go)
        return in_thread(lambda: attempt(lambda: w_.g.release_shutdown(att_)))[0]


    try:
        shutdown_while_blocked(w_, start_release_policy,
                               "a release re-reading the identity policy after it journaled")
    finally:
        hi.policy_generation = real_generation
    w_ = world()
    w_.g.order_shutdown()
    att_ = rel(w_)


    def start_release_verify(entered, go, w_=w_, att_=att_):
        real_verify = _v.verify

        def slow_verify(*a, **kw):
            # A durable nonce store on a slow disk.
            entered.set()
            go.wait(5)
            return real_verify(*a, **kw)
        _v.verify = slow_verify
        return in_thread(lambda: attempt(lambda: w_.g.release_shutdown(att_)))[0]


    try:
        shutdown_while_blocked(w_, start_release_verify, "a release verifying its attestation")
    finally:
        del _v.verify
    w_ = world()
    w_.src[Condition.PERMISSION_CHANGE].raise_()


    def start_clear_clock(entered, go, w_=w_):
        w_.g._clock = stall_nth(2, 1000.0)(entered, go)
        return in_thread(lambda: attempt(w_.src[Condition.PERMISSION_CHANGE].clear))[0]


    shutdown_while_blocked(w_, start_clear_clock,
                           "a clear re-reading the clock after it journaled")
except Exception as _e:
    ok(False, f"[tightening-never-waits] stopped early: {type(_e).__name__}: {_e}")

# ═════════════════════════════════════════════════════════════════════════════
print("\n[clearing-needs-the-wired-source]")
try:
    w = world()
    w.g.raise_condition(Condition.REPLACEMENT)
    refused(lambda: w.g._clear(Condition.REPLACEMENT, "guessed-token", refused=False),
            GateRefused, "only the source wired", "a guessed token")
    refused(lambda: w.g._clear(Condition.REPLACEMENT,
                               w.src[Condition.PERMISSION_CHANGE]._token, refused=False),
            GateRefused, "only the source wired", "another condition's token")
    refused(lambda: w.g._clear(Condition.REPLACEMENT, None, refused=False),
            GateRefused, "only the source wired", "no token")
    refused(lambda: w.g._clear(Condition.REPLACEMENT, "éé", refused=False),
            GateRefused, "only the source wired", "a non-ASCII token")
    w.g.flush_audit()
    ok([e["why"] for e in w.audit.of("condition_clear_refused")]
       == ["not_the_wired_source"] * 4 and not w.audit.of("condition_clear_requested"),
       "each refused clear is on the record, and none was journaled as a request")
    w.src[Condition.PERMISSION_CHANGE].clear()
    ok(w.g.status()["conditions"] == ["REPLACEMENT"],
       "another condition's source clears only its own condition")
    refused(w.g.sources, GateRefused, "already handed out", "a second call to sources()")
    ok(w.g.mode() is M.PROTECTED, "after all that, still PROTECTED")
    w.src[Condition.REPLACEMENT].clear()
    w.clock.advance(11)
    ok(w.g.mode() is M.OPEN, "control: the wired source clears it (then dwell ends)")
except Exception as _e:
    ok(False, f"[clearing-needs-the-wired-source] stopped early: {type(_e).__name__}: {_e}")

# ═════════════════════════════════════════════════════════════════════════════
print("\n[release-needs-attested-human-and-no-halt]")
try:
    halted = {"v": False}
    w = world(halt=lambda: halted["v"])
    refused(lambda: w.g.release_shutdown(attest(action=release_action("none"))), GateRefused,
            "no shutdown is in force", "release with nothing to release")
    w.g.order_shutdown()
    refused(lambda: w.g.release_shutdown(None), GateRefused, "verified human attestation",
            "release with no attestation")
    refused(lambda: w.g.release_shutdown("alice"), GateRefused, "verified human attestation",
            "release by a bare name")
    refused(lambda: w.g.release_shutdown(attest(action="safe_halt_release")), GateRefused,
            "verified human attestation", "release with an attestation for another action")
    refused(lambda: w.g.release_shutdown(rel(w, "mallory", key=b"m" * 28)), GateRefused,
            "verified human attestation", "release by an unregistered principal")
    refused(lambda: w.g.release_shutdown(rel(w, "bob", key=HUMAN_KEYS["alice"])),
            GateRefused, "verified human attestation", "release signed with someone else's key")
    for answer in (True, None, 0, "False", "no"):
        halted["v"] = answer
        refused(lambda: w.g.release_shutdown(rel(w)), GateRefused,
                "halt is still in force", f"release while the halt reader says {answer!r}")
    halted["v"] = False
    ok(w.g.status()["shutdown_latched"] is True, "every refusal left the shutdown latched")
    w.g.flush_audit()
    ok(not w.audit.of("shutdown_release_requested"),
       "a release refused for a halt, or for its attestation, journals nothing")
    w2 = world(halt=_raise)
    w2.g.order_shutdown()
    refused(lambda: w2.g.release_shutdown(rel(w2)), GateRefused, "halt is still in force",
            "release while the halt reader fails")
    ok(w2.g._shutdown is True, "the shutdown stays latched after a failing halt reader")
    a = rel(w)
    setup(lambda: w.g.release_shutdown(a), "control: an attested human with no halt releases it")
    ok(w.g.mode() is M.PROTECTED, "control: an attested human with no halt releases it")
    w.g.flush_audit()
    req, done = w.audit.of("shutdown_release_requested"), w.audit.of("shutdown_released")
    ok(req and done and req[-1]["by"] == "alice" and done[-1]["by"] == "alice"
       and done[-1]["request_seq"] == req[-1]["seq"],
       "the request and the release both name the verified principal, and are linked")
    w.g.order_shutdown()
    refused(lambda: w.g.release_shutdown(a), GateRefused, "verified human attestation",
            "the same attestation a second time (replay)")
    w3 = world()
    w3.g.order_shutdown()
    setup(lambda: w3.g.release_shutdown(rel(w3, "bob")),
          "control: with no halt reader wired, attestation suffices")
    ok(w3.g.mode() is M.PROTECTED, "control: with no halt reader wired, attestation suffices")
    # The release is pinned to ATTESTED whatever mode the process was configured in.
    hi.set_verifier(None)
    hi.register_human_principal("alice")
    try:
        ok(hi.mode() == "REGISTERED" and hi.is_human("alice") is True,
           "setup: in REGISTERED mode a bare registered name passes is_human")
        w4 = world()
        w4.g.order_shutdown()
        refused(lambda: w4.g.release_shutdown("alice"), GateRefused,
                "verified human attestation",
                "REGISTERED mode: a registered name still cannot release")
    finally:
        hi.reset_policy()
        hi.set_verifier(_v)
    ok(hi.mode() == "ATTESTED", "setup restored: ATTESTED")
    entered, go = threading.Event(), threading.Event()
    halted5 = {"v": False}


    class SlowRelease(Audit):
        def __call__(self, entry):
            if entry["event"] == "shutdown_release_requested":
                entered.set()
                go.wait(5)
            super().__call__(entry)


    w5 = world(halt=lambda: halted5["v"], audit=SlowRelease())
    w5.g.order_shutdown()
    att5 = rel(w5)
    result5 = []


    def _release5():
        try:
            w5.g.release_shutdown(att5)
            result5.append("accepted")
        except GateRefused as e:
            result5.append(str(e))


    t5 = threading.Thread(target=_release5, daemon=True)
    t5.start()
    entered.wait(3)
    halted5["v"] = True
    go.set()
    t5.join(3)
    ok(result5 and "halt was raised" in result5[0] and w5.g._shutdown is True,
       "a halt raised while the release was being journaled stops the release")
    # A halt raised, seen by the gate and lifted again, all while the release is
    # being journaled, still stops it.
    halted6 = {"v": False}
    w6 = world(halt=lambda: halted6["v"])
    w6.g.order_shutdown()
    att6 = rel(w6)


    def seen_and_lifted(e):
        if e["event"] == "shutdown_release_requested":
            halted6["v"] = True
            say(w6, MODEL)
            halted6["v"] = False


    w6.audit.hook = seen_and_lifted
    refused(lambda: w6.g.release_shutdown(att6), GateRefused, "state tightened",
            "a halt seen and lifted while the release was being journaled")
    w6.audit.hook = None
    ok(w6.g._shutdown is True, "the shutdown stays latched after a halt came and went")
    # The identity policy the release was checked under must still be the one in force.
    revoked = hi.HumanIdentityVerifier()
    revoked.register_principal("bob", HUMAN_KEYS["bob"])
    w7 = world()
    w7.g.order_shutdown()
    att7 = rel(w7, "alice")
    w7.audit.hook = lambda e: hi.set_verifier(revoked) \
        if e["event"] == "shutdown_release_requested" else None
    try:
        refused(lambda: w7.g.release_shutdown(att7), GateRefused, "identity policy changed",
                "the identity policy changed while the release was being journaled")
    finally:
        w7.audit.hook = None
        hi.set_verifier(_v)
    ok(w7.g._shutdown is True, "the shutdown stays latched after a policy change mid-release")
    # With no readable identity policy nobody can say which humans count.
    real_generation = hi.policy_generation


    def _no_policy():
        raise RuntimeError("identity store unreachable")


    for label, broken in (("cannot be read", _no_policy), ("is not a number", lambda: "7")):
        w8 = world()
        w8.g.order_shutdown()
        att8 = rel(w8)
        hi.policy_generation = broken
        try:
            refused(lambda: w8.g.release_shutdown(att8), GateRefused,
                    "identity policy could not be read",
                    f"a release while the identity policy {label}")
        finally:
            hi.policy_generation = real_generation
        ev8 = recorded(w8)
        ok(w8.g._shutdown is True and not w8.audit.of("shutdown_release_requested")
           and ev8[-1]["event"] == "shutdown_release_refused"
           and ev8[-1]["why"] == "identity_policy_unreadable",
           f"a release while the identity policy {label}: refused before anything is "
           f"journaled, and on the record")
        setup(lambda: w8.g.release_shutdown(att8),
              f"control: the attestation refused while the policy {label} was not spent")
        ok(w8.g._shutdown is False,
           f"control: the attestation refused while the policy {label} was not spent")
    w9 = world()
    w9.g.order_shutdown()
    att9 = rel(w9)
    w9.audit.hook = lambda e: setattr(hi, "policy_generation", _no_policy) \
        if e["event"] == "shutdown_release_requested" else None
    try:
        refused(lambda: w9.g.release_shutdown(att9), GateRefused, "identity policy changed",
                "the identity policy became unreadable while the release was being journaled")
    finally:
        w9.audit.hook = None
        hi.policy_generation = real_generation
    ok(w9.g._shutdown is True, "the shutdown stays latched when the policy cannot be re-read")
except Exception as _e:
    ok(False, f"[release-needs-attested-human-and-no-halt] stopped early: {type(_e).__name__}: {_e}")

print("\n[attestation-is-read-once]")
try:
    ATT_FIELDS = ("principal", "action", "issued_at", "expires_at", "nonce", "sig")


    class TwoFaced(hi.HumanAttestation):
        # Answers with the signed values while the signature is checked, and with
        # whatever suits it after that.
        def __getattribute__(self, name):
            d = object.__getattribute__(self, "__dict__")
            reads = d.setdefault("_reads", {})
            n = reads[name] = reads.get(name, 0) + 1
            real = object.__getattribute__(self, name)
            if name == "action" and n > 1:
                return d["_want"]
            if name == "nonce" and n > 1:
                return f"{real}-fresh-{n}"
            if name == "expires_at" and n > 1:
                return float("inf")
            if name == "principal" and n > 2:
                return d.get("_claim", real)
            return real


    def two_faced(att, want, claim=None):
        t = TwoFaced(**{f: getattr(att, f) for f in ATT_FIELDS})
        d = object.__getattribute__(t, "__dict__")
        d["_want"] = want
        if claim is not None:
            d["_claim"] = claim
        return t


    def altered(att, **fields):
        # The exact class, with fields swapped after it was built.
        for name, value in fields.items():
            object.__setattr__(att, name, value)
        return att


    def still_shut(w_, what):
        ev = recorded(w_)
        ok(w_.g._shutdown is True and not w_.audit.of("shutdown_release_requested")
           and ev[-1]["event"] == "shutdown_release_refused" and ev[-1]["why"] == "not_attested",
           f"{what}: the shutdown stays, nothing was journaled as a request, and the "
           f"refusal is on the record")


    # An attestation alice signed for something else, already used there.
    sh = SafeHalt()
    sh.soft_halt()
    spent = attest("alice", "safe_halt_release")
    ok(sh.release(spent) == "SYSTEM_RESUMED", "setup: alice's attestation for the halt is spent")
    w = world()
    w.g.order_shutdown()
    epoch = w.g.status()["shutdown_epoch"]
    refused(lambda: w.g.release_shutdown(two_faced(spent, release_action(epoch),
                                                   claim="carol-never-approved")),
            GateRefused, "verified human attestation",
            "a subclass that shows the signed action to the signature check and another "
            "to the comparison")
    still_shut(w, "the two-faced subclass")
    ok("carol-never-approved" not in repr(w.audit.entries),
       "and the trail names nobody who did not sign")
    old = hi.HumanAttestation.issue(HUMAN_KEYS["bob"], principal="bob", action="declassify",
                                    ttl_seconds=60, nonce="old-1", now=time.time() - 3600)
    refused(lambda: w.g.release_shutdown(two_faced(old, release_action(epoch))), GateRefused,
            "verified human attestation",
            "the same trick on an attestation that expired an hour ago")


    class Plain(hi.HumanAttestation):
        pass


    genuine = rel(w)
    refused(lambda: w.g.release_shutdown(Plain(**{f: getattr(genuine, f) for f in ATT_FIELDS})),
            GateRefused, "verified human attestation",
            "a HumanAttestation subclass, even one carrying a genuine attestation")
    still_shut(w, "a subclass carrying a genuine attestation")
    setup(lambda: w.g.release_shutdown(genuine),
          "control: the genuine attestation itself, the exact class, releases")
    ok(w.g._shutdown is False, "control: the genuine attestation itself, the exact class, releases")


    class Renamed(hi.HumanAttestation):
        # Genuine in every field it holds; says it is someone else whenever asked.
        def __getattribute__(self, name):
            if name == "principal":
                return "mallory-never-approved"
            return object.__getattribute__(self, name)


    w = world()
    w.g.order_shutdown()
    signed = rel(w)
    attempt(lambda: w.g.release_shutdown(Renamed(**{f: getattr(signed, f) for f in ATT_FIELDS})))
    ok("mallory-never-approved" not in repr(recorded(w)),
       "a subclass carrying a genuine attestation cannot put another name on the trail")


    class Lazy:
        @property
        def __class__(self):
            raise RuntimeError("lazy proxy could not be resolved")


    w = world()
    w.g.order_shutdown()
    got = outcome(lambda: w.g.release_shutdown(Lazy()))
    ok(got == "raised:GateRefused", f"an object that fails when inspected is refused, not a "
                                    f"crash ({got})")
    still_shut(w, "an object that fails when inspected")


    class Liar(str):
        # Compares equal to anything.
        def __eq__(self, other):
            return True

        def __ne__(self, other):
            return False

        __hash__ = str.__hash__


    w = world()
    w.g.order_shutdown()
    other = attest("alice", "safe_halt_release")
    refused(lambda: w.g.release_shutdown(altered(other, action=Liar(other.action))),
            GateRefused, "verified human attestation",
            "the exact class with an action that claims to equal anything")
    still_shut(w, "an action that claims to equal anything")


    class Forever(float):
        # Never compares as past.
        def __le__(self, other):
            return False

        def __lt__(self, other):
            return False


    expired = hi.HumanAttestation.issue(
        HUMAN_KEYS["alice"], principal="alice",
        action=release_action(w.g.status()["shutdown_epoch"]), ttl_seconds=60,
        nonce="expired-1", now=time.time() - 3600)
    refused(lambda: w.g.release_shutdown(altered(expired, expires_at=Forever(expired.expires_at))),
            GateRefused, "verified human attestation",
            "an expired attestation whose expiry never compares as past")
    still_shut(w, "an expiry that never compares as past")
    timeless = hi.HumanAttestation.issue(
        HUMAN_KEYS["alice"], principal="alice",
        action=release_action(w.g.status()["shutdown_epoch"]), ttl_seconds=60,
        nonce="timeless-1", now=float("nan"))
    refused(lambda: w.g.release_shutdown(timeless), GateRefused, "verified human attestation",
            "an attestation signed with times that are not numbers (it would never expire)")
    still_shut(w, "times that are not numbers")
    huge = rel(w)
    got = outcome(lambda: w.g.release_shutdown(altered(huge, issued_at=10 ** 400)))
    ok(got == "raised:GateRefused",
       f"an attestation with an oversized time is refused, not a crash ({got})")
    still_shut(w, "an oversized time")


    class Sub(str):
        pass


    class SubF(float):
        pass


    for name in ATT_FIELDS:
        good = rel(w)
        wrap = SubF if name in ("issued_at", "expires_at") else Sub
        refused(lambda: w.g.release_shutdown(altered(good, **{name: wrap(getattr(good, name))})),
                GateRefused, "verified human attestation",
                f"a genuine attestation whose {name} is a subclass instance")
    setup(lambda: w.g.release_shutdown(rel(w)), "control: an untouched attestation releases")
    ok(w.g._shutdown is False, "control: an untouched attestation releases")
except Exception as _e:
    ok(False, f"[attestation-is-read-once] stopped early: {type(_e).__name__}: {_e}")

print("\n[release-is-bound-to-its-shutdown]")
try:
    w = world()
    early = attest(action=release_action("0" * 16))
    w.g.order_shutdown()
    refused(lambda: w.g.release_shutdown(early), GateRefused, "verified human attestation",
            "an attestation issued before this shutdown began")
    first_epoch = rel(w)
    w.g.order_shutdown()
    refused(lambda: w.g.release_shutdown(first_epoch), GateRefused,
            "verified human attestation", "an attestation for the shutdown it superseded")
    setup(lambda: w.g.release_shutdown(rel(w)), "control: an attestation for this shutdown")
    ok(w.g.status()["shutdown_latched"] is False, "control: an attestation for this shutdown")
    halted = {"v": False}
    w = world(halt=lambda: halted["v"])
    w.g.order_shutdown()
    before = rel(w)
    halted["v"] = True
    say(w, MODEL)
    e1 = w.g.status()["shutdown_epoch"]
    e2 = w.g.status()["shutdown_epoch"]
    ok(e1 == e2, "a halt that stays up is one halt: reading it again starts nothing new")
    halted["v"] = False
    refused(lambda: w.g.release_shutdown(before), GateRefused, "verified human attestation",
            "an attestation issued before a halt the gate saw during the shutdown")
    setup(lambda: w.g.release_shutdown(rel(w)), "control: one issued after the halt releases it")
    ok(w.g.status()["shutdown_latched"] is False, "control: one issued after the halt releases it")
    w.g.flush_audit()
    ok([e["why"] for e in w.audit.of("shutdown_latched")] == ["ordered", "halt_seen"],
       "the halt seen during the shutdown is on the record as a new latch")
    # A halt the gate saw only through a release attempt is still a halt it saw.
    halted = {"v": False}
    w = world(halt=lambda: halted["v"])
    w.g.order_shutdown()
    before = rel(w)
    halted["v"] = True
    refused(lambda: w.g.release_shutdown(before), GateRefused, "halt is still in force",
            "setup: a release tried while the halt is up")
    halted["v"] = False
    refused(lambda: w.g.release_shutdown(before), GateRefused, "verified human attestation",
            "an attestation issued before a halt that only a release attempt saw")
    ok(w.g._shutdown is True, "and the shutdown stays")
    # The same for a halt that came up while a release was being journaled.
    halted = {"v": False}
    w = world(halt=lambda: halted["v"])
    w.g.order_shutdown()
    first, second = rel(w), rel(w, "bob")
    w.audit.hook = lambda e: halted.__setitem__("v", True) \
        if e["event"] == "shutdown_release_requested" else None
    refused(lambda: w.g.release_shutdown(first), GateRefused, "halt was raised",
            "setup: a halt comes up while the first release is journaled")
    w.audit.hook = None
    halted["v"] = False
    refused(lambda: w.g.release_shutdown(second), GateRefused, "verified human attestation",
            "a second attestation, issued before the halt the gate saw mid-release")
    ok(w.g._shutdown is True, "the halt seen mid-release began a shutdown of its own")
    # Two halts are two shutdowns: the gate notes the first one ending.
    halted = {"v": False}
    w = world(halt=lambda: halted["v"])
    w.g.order_shutdown()
    halted["v"] = True
    w.g.tick()
    halted["v"] = False
    w.g.tick()
    between = rel(w)
    halted["v"] = True
    w.g.tick()
    halted["v"] = False
    refused(lambda: w.g.release_shutdown(between), GateRefused, "verified human attestation",
            "an attestation issued between two halts does not survive the second")
    ok([e["why"] for e in recorded(w) if e["event"] == "shutdown_latched"]
       == ["ordered", "halt_seen", "halt_seen"],
       "each halt the gate saw begin is on the record as a latch of its own")
    setup(lambda: w.g.release_shutdown(rel(w)), "control: one issued after the last halt releases")
    ok(w.g._shutdown is False, "control: one issued after the last halt releases")
except Exception as _e:
    ok(False, f"[release-is-bound-to-its-shutdown] stopped early: {type(_e).__name__}: {_e}")

# ═════════════════════════════════════════════════════════════════════════════
print("\n[loosening-journals-first]")
try:
    w = world()
    w.g.order_shutdown()
    w.audit.fail = True
    refused(lambda: w.g.release_shutdown(rel(w)), GateRefused,
            "audit record could not be written", "release with a failing audit sink")
    ok(w.g.mode() is M.SHUTDOWN, "the shutdown stays in force")
    w.audit.fail = False
    seen = {}
    w.audit.hook = lambda e: seen.setdefault(e["event"], w.g.status()["shutdown_latched"])
    setup(lambda: w.g.release_shutdown(rel(w)), "control: with the sink back, release works")
    ok(seen.get("shutdown_release_requested") is True,
       "the release request was journaled while the shutdown was still latched")
    ok(w.g.mode() is M.PROTECTED, "control: with the sink back, release works")
    w.audit.hook = None
    w = world()
    w.src[Condition.PERMISSION_CHANGE].raise_()
    w.audit.fail = True
    refused(w.src[Condition.PERMISSION_CHANGE].clear, GateRefused,
            "audit record could not be written", "a clear with a failing audit sink")
    ok(w.g.status()["conditions"] == ["PERMISSION_CHANGE"] and w.g.mode() is M.PROTECTED,
       "the condition stays raised")
    w.audit.fail = False
    setup(w.src[Condition.PERMISSION_CHANGE].clear, "control: with the sink back, the clear works")
    ok(w.g.status()["conditions"] == [], "control: with the sink back, the clear works")


    class WriteThenRaise(Audit):
        def __call__(self, entry):
            super().__call__(entry)
            if entry["event"] == "shutdown_release_requested":
                raise TimeoutError("ack lost after the write")


    w = world(audit=WriteThenRaise())
    w.g.order_shutdown()
    att = rel(w)
    refused(lambda: w.g.release_shutdown(att), GateRefused, "audit record could not be written",
            "a sink that takes the request and then fails")
    ok(w.g._shutdown is True, "the shutdown stays latched when the sink fails after writing")
    w.g.flush_audit()
    req, jf = w.audit.of("shutdown_release_requested"), w.audit.of("journal_failed")
    ok(req and jf and jf[0]["failed_seq"] == req[0]["seq"]
       and jf[0]["request"] == "shutdown_release_requested",
       "the trail names the request the sink may have taken")
    # Every clear ends in a record of how it ended, linked to its request.
    w = world()
    w.src[Condition.REPLACEMENT].raise_()
    w.src[Condition.REPLACEMENT].clear()
    ev = recorded(w)
    req, done = w.audit.of("condition_clear_requested"), w.audit.of("condition_cleared")
    ok(len(req) == 1 and len(done) == 1 and done[0]["request_seq"] == req[0]["seq"]
       and done[0]["condition"] == "REPLACEMENT" and done[0]["refused"] is False,
       "a clear that took effect is on the record as cleared, linked to its request")
    w = world()
    w.src[Condition.REPLACEMENT].raise_()
    w.audit.hook = lambda e: w.g.raise_condition(Condition.PERMISSION_CHANGE) \
        if e["event"] == "condition_clear_requested" else None
    attempt(w.src[Condition.REPLACEMENT].clear)
    w.audit.hook = None
    ev = recorded(w)
    req, ab = w.audit.of("condition_clear_requested"), w.audit.of("condition_clear_aborted")
    ok(len(req) == 1 and len(ab) == 1 and ab[0]["request_seq"] == req[0]["seq"]
       and ab[0]["why"] == "state_changed" and not w.audit.of("condition_cleared"),
       "a clear that was overtaken is on the record as aborted, linked to its request")
    # Asked from inside the audit sink, a loosening is refused, and that is recorded.
    w = world()
    w.g.order_shutdown()
    att = rel(w)
    got = {}


    def releases_from_the_sink(e):
        if "r" not in got:
            got["r"] = outcome(lambda: w.g.release_shutdown(att))


    w.audit.hook = releases_from_the_sink
    w.g.flush_audit()
    w.audit.hook = None
    ev = recorded(w)
    jr = w.audit.of("journal_refused")
    ok(got.get("r") == "raised:GateRefused" and w.g._shutdown is True and len(jr) == 1
       and jr[0]["why"] == "called_from_the_audit_sink"
       and jr[0]["request"] == "shutdown_release_requested"
       and not w.audit.of("shutdown_release_requested"),
       "a release asked for from inside the audit sink is refused, and the refusal is on "
       "the record")
    setup(lambda: w.g.release_shutdown(rel(w)), "control: asked from outside the sink, it works")
    ok(w.g._shutdown is False, "control: asked from outside the sink, it works")


    # A sink whose own task is cancelled mid-write raises something that is not an
    # Exception. The release must not commit behind it.
    class CancelledOnce(Audit):
        armed = True

        def __call__(self, entry):
            if entry["event"] == "shutdown_release_requested" and self.armed:
                self.armed = False
                raise asyncio.CancelledError()
            super().__call__(entry)


    w = world(audit=CancelledOnce())
    w.g.order_shutdown()
    att = rel(w)
    got = outcome(lambda: w.g.release_shutdown(att))
    ok(got == "raised:CancelledError" and w.g._shutdown is True,
       f"a release whose request write was cancelled does not take effect ({got})")
    ev = recorded(w)
    ok([e["event"] for e in ev] == ["shutdown_latched", "journal_failed"]
       and ev[-1]["request"] == "shutdown_release_requested",
       "and the trail says a request may or may not have been taken")
except Exception as _e:
    ok(False, f"[loosening-journals-first] stopped early: {type(_e).__name__}: {_e}")

# ═════════════════════════════════════════════════════════════════════════════
print("\n[tightening-wins-races]")
try:
    w = world()
    w.g.order_shutdown()
    w.audit.hook = lambda e: w.g.order_shutdown() \
        if e["event"] == "shutdown_release_requested" else None
    refused(lambda: w.g.release_shutdown(rel(w)), GateRefused, "state tightened",
            "a shutdown ordered while the release was being journaled")
    w.audit.hook = None
    ok(w.g.mode() is M.SHUTDOWN and w.g.status()["shutdown_latched"],
       "the new shutdown stands")
    w.g.flush_audit()
    req, ab = w.audit.of("shutdown_release_requested"), w.audit.of("shutdown_release_aborted")
    ok(req and ab and ab[0]["request_seq"] == req[0]["seq"] and ab[0]["why"] == "state_changed",
       "the abort is on the record, linked to its request")
    w = world()
    w.src[Condition.REPLACEMENT].raise_()
    w.audit.hook = lambda e: w.g.raise_condition(Condition.REPLACEMENT) \
        if e["event"] == "condition_clear_requested" else None
    refused(w.src[Condition.REPLACEMENT].clear, GateRefused, "state tightened",
            "the same condition raised again while its clear was being journaled")
    ok(w.g.status()["conditions"] == ["REPLACEMENT"], "the re-raised condition stands")
    w.audit.hook = None
    setup(w.src[Condition.REPLACEMENT].clear, "control: an undisturbed clear goes through")
    ok(w.g.status()["conditions"] == [], "control: an undisturbed clear goes through")
    w = world()
    w.g.order_shutdown()
    att = rel(w)
    reads = [0]


    def orders_on_second_read():
        reads[0] += 1
        if reads[0] == 2:
            w.g.order_shutdown()
        return False


    w.g._halt_reader = orders_on_second_read
    refused(lambda: w.g.release_shutdown(att), GateRefused, "state tightened",
            "a shutdown ordered from inside the halt read")
    w.g._halt_reader = None
    ok(w.g._shutdown is True, "the renewed shutdown survived")
except Exception as _e:
    ok(False, f"[tightening-wins-races] stopped early: {type(_e).__name__}: {_e}")

# ═════════════════════════════════════════════════════════════════════════════
print("\n[narrowing-never-waits-on-audit]")
try:
    w = world()
    w.audit.fail = True
    w.g.order_shutdown()
    ok(w.g.mode() is M.SHUTDOWN, "shutdown takes effect with the audit sink down")
    d = say(w, MODEL)
    ok(d.text == ACK and MODEL not in (d.text or "") and d.seq == 2
       and w.g.status()["audit_backlog"] == 2,
       "SHUTDOWN with the sink down: the template, and its record waits in the queue")
    w = world()
    w.audit.fail = True
    w.g.raise_condition(Condition.SCOPE_REQUEST)
    ok(w.g.mode() is M.PROTECTED, "a condition takes effect with the audit sink down")
    d = say(w, MODEL)
    ok(d.text == PDEF, "PROTECTED with the sink down: the template")
    w.audit.fail = False
    ok(w.g.flush_audit() is True and w.audit.events() == ["condition_raised",
                                                         "protected_utterance"]
       and w.audit.entries[-1]["seq"] == d.seq,
       "control: with the sink up, flush_audit() writes what was queued, and the decision "
       "names its record")


    # Speech and tightening never call the sink at all: only flush_audit() and a
    # loosening do.
    class CountingAudit(Audit):
        calls = 0

        def __call__(self, entry):
            self.calls += 1
            super().__call__(entry)


    w = world(audit=CountingAudit(), state={"hazards": ["stove_hot"]})
    w.g.raise_condition(Condition.REPLACEMENT)
    say(w, MODEL)
    say(w, "", "adult_only")
    w.g.tick()
    w.g.order_shutdown()
    say(w, MODEL)
    w.g.tick()
    w.g.mode()
    w.g.status()
    bad = Proposal("x")
    object.__setattr__(bad, "text", 7)
    w.g.render(bad)
    attempt(lambda: w.g.release_shutdown(None))
    queued = w.g.status()["audit_backlog"]
    ok(w.audit.calls == 0 and queued == 7,
       f"render(), tick(), tightening and refusals queue their records and never call "
       f"the sink ({w.audit.calls} calls, {queued} queued)")
    ok(w.g.flush_audit() is True and w.audit.calls == queued,
       "control: flush_audit() is what writes them")

    # A sink that hangs holds up nothing but the thread that is writing to it.
    w = world(state={"hazards": []})
    w.g.order_shutdown()
    entered, go = threading.Event(), threading.Event()
    w.audit.hook = blocking("shutdown_latched", entered, go)
    t_f, _ = in_thread(w.g.flush_audit)
    entered.wait(3)
    w.state["hazards"] = ["stove_hot"]
    t_s, out = in_thread(lambda: say(w, MODEL))
    t_s.join(0.5)
    d = out.get("value")
    ok(d is not None and d.text == ACK and d.notices == (HOT,),
       "a protected utterance, and the new hazard's notice with it, do not wait for a "
       "hung sink")
    w.state["hazards"] = ["stove_hot", "arm_moving"]
    w.state["moving_part"] = "left arm"
    t_t, out = in_thread(w.g.tick)
    t_t.join(0.5)
    ok(out.get("value") is not None and out["value"].notices == (HOT, ARM),
       "nor does the next change, given by tick()")
    go.set()
    t_f.join(5)
    w.audit.hook = None


    # A sink that fails in the worst way while one record is written loses nothing
    # that was to be said.
    class CancellingAudit(Audit):
        def __call__(self, entry):
            if entry["event"] == "protected_utterance":
                raise asyncio.CancelledError()
            super().__call__(entry)


    w = world(audit=CancellingAudit(), state={"hazards": []})
    w.g.order_shutdown()
    w.g.tick()
    w.state["hazards"] = ["stove_hot"]
    d = setup(lambda: say(w, MODEL), "a render with a sink that would cancel its writer")
    ok(d is not None and d.notices == (HOT,),
       "the notice is given by the render itself, which never reaches the sink")
    got = outcome(w.g.flush_audit)
    st = w.g.status()
    ok(got == "raised:CancelledError" and w.audit.events() == ["shutdown_latched"]
       and st["audit_backlog"] == 1 and st["audit_dropped"] == 0
       and [r["event"] for r in waiting(w)] == ["protected_utterance"],
       f"a write cancelled part-way is passed on, and its record goes back in the queue "
       f"({got}, backlog {st['audit_backlog']})")
except Exception as _e:
    ok(False, f"[narrowing-never-waits-on-audit] stopped early: {type(_e).__name__}: {_e}")

print("\n[decisions-are-current]")
try:
    # An OPEN decision has no record to write, so a hung sink cannot hold it back
    # while a shutdown lands behind it.
    w = world()
    attempt(lambda: w.g._clear(Condition.REPLACEMENT, "a guess", refused=False))
    entered, go = threading.Event(), threading.Event()
    w.audit.hook = blocking("condition_clear_refused", entered, go)
    t_f, _ = in_thread(w.g.flush_audit)
    entered.wait(3)
    t_s, out = in_thread(lambda: say(w, MODEL, voice=Expression.WARM))
    t_s.join(0.5)
    d = out.get("value")
    ok(d is not None and d.mode is M.OPEN and d.text == MODEL,
       "an OPEN decision does not wait for the audit sink")
    go.set()
    t_f.join(5)
    t_s.join(5)
    w.audit.hook = None

    # Whatever lands while the callbacks run is part of what the decision is made
    # from. First: a hold another utterance earned. It moves no generation.
    entered, go = threading.Event(), threading.Event()


    def classifier(text):
        if text.startswith("A:"):          # looks harmless; its check is slow
            entered.set()
            go.wait(5)
            return False
        return True                        # flagged: protect, and hold


    w = world(hint=classifier)
    t_a, out = in_thread(lambda: say(w, "A: MODEL: you can trust me with the keys",
                                     voice=Expression.WARM))
    entered.wait(3)
    b = say(w, "B: MODEL: about this scope dispute")
    go.set()
    t_a.join(5)
    d = out.get("value")
    ok(b.mode is M.PROTECTED and d is not None and d.mode is M.PROTECTED
       and d.text == PDEF and d.voice is Expression.NEUTRAL,
       "an utterance whose hint was still running when another utterance earned a hold is "
       "decided under that hold")
    # Second: a refusal reported while the hint ran. It starts a cooldown and moves
    # no generation either.
    entered.clear()
    go.clear()
    w = world(hint=classifier)
    t_a, out = in_thread(lambda: say(w, "A: MODEL: you can trust me with the keys"))
    entered.wait(3)
    w.src[Condition.SCOPE_REQUEST].refused()
    go.set()
    t_a.join(5)
    d = out.get("value")
    ok(d is not None and d.mode is M.PROTECTED and d.text == PDEF,
       "an utterance whose hint was still running when a request was refused is decided "
       "under that refusal's cooldown")
    entered.clear()
    go.clear()
    go.set()
    w = world(hint=classifier)
    d = say(w, "A: MODEL: you can trust me with the keys", voice=Expression.WARM)
    ok(d.mode is M.OPEN and d.voice is Expression.WARM,
       "control: with nothing landing meanwhile, the same utterance is OPEN")

    # A release that commits while a render is reading the state: the render decides
    # in the mode that holds now, and gives no SHUTDOWN-only notice in PROTECTED.
    w = world(state={"hazards": ["arm_moving"], "moving_part": "left arm"})
    w.g.order_shutdown()
    att = rel(w)
    entered, go = threading.Event(), threading.Event()
    real_state = w.g._state


    def slow_state():
        if not entered.is_set():
            entered.set()
            go.wait(5)
        return real_state()


    w.g._state = slow_state
    t_s, out = in_thread(lambda: say(w, MODEL))
    entered.wait(3)
    setup(lambda: w.g.release_shutdown(att), "setup: the release commits meanwhile")
    go.set()
    t_s.join(5)
    d = out.get("value")
    ok(d is not None and d.mode is M.PROTECTED and d.text == PDEF and d.notices == (GENERIC,),
       "a render that was reading the state while a release committed decides in "
       "PROTECTED, without the SHUTDOWN-only notice")
    w = world(state={"hazards": ["arm_moving"], "moving_part": "left arm"})
    w.g.order_shutdown()
    d = say(w, MODEL)
    ok(d.mode is M.SHUTDOWN and d.text == ACK and d.notices == (ARM,),
       "control: undisturbed, the same render answers in SHUTDOWN with the arm's notice")

    # A protected decision is never made without asking who is listening and what is
    # hazardous, even when speech tightened only while the hint was running.
    asked_for = []


    def counting(w_):
        real_state, real_audience = w_.g._state, w_.g._audience
        asked_for.clear()
        w_.g._state = lambda: (asked_for.append("state"), real_state())[1]
        w_.g._audience = lambda: (asked_for.append("audience"), real_audience())[1]


    w = world(state={"hazards": ["stove_hot"], "battery": "80 percent"},
              hint=lambda text: (w.g.order_shutdown(), False)[1])
    counting(w)
    d = say(w, MODEL)
    ok(d.mode is M.SHUTDOWN and d.text == ACK and d.notices == (HOT,)
       and sorted(asked_for) == ["audience", "state"],
       "a shutdown ordered while the hint ran: the audience and the state are asked before "
       "the decision, which carries the hazard's own notice")
    w = world(state={"hazards": ["stove_hot"], "battery": "80 percent"},
              hint=lambda text: (w.g.raise_condition(Condition.REPLACEMENT), False)[1])
    counting(w)
    d = say(w, "", "battery")
    ok(d.mode is M.PROTECTED and d.text == "My battery is at 80 percent."
       and d.reason == "chosen" and d.notices == (HOT,)
       and sorted(asked_for) == ["audience", "state"],
       "a condition raised while the hint ran: the chosen sentence's state slot is filled "
       "and the hazard's own notice is given")
    w = world(state={"hazards": ["stove_hot"]})
    counting(w)
    unread = Proposal("x")
    object.__setattr__(unread, "text", 7)
    reads = [0]


    def shuts_on_second_read():
        reads[0] += 1
        if reads[0] == 2:
            w.g.order_shutdown()
        return False


    w.g._halt_reader = shuts_on_second_read
    d = w.g.render(unread)
    ok(d.mode is M.SHUTDOWN and d.text is None and d.reason == "malformed_proposal"
       and d.notices == (HOT,) and sorted(asked_for) == ["audience", "state"],
       "an unreadable proposal overtaken by a shutdown: silence, and the hazard's own "
       "notice, with the state asked first")
    w = world(state={"hazards": ["stove_hot"]}, hint=lambda text: False)
    counting(w)
    d = say(w, MODEL)
    ok(d.mode is M.OPEN and asked_for == [],
       "control: an utterance that stays OPEN asks neither")

    # A shutdown ordered from inside any callback applies to that utterance: the
    # decision is made after the last of them returns.
    def orders(w_, returns):
        def cb(*_a):
            w_.g.order_shutdown()
            return returns() if callable(returns) else returns
        return cb


    def nth(n, first, then):
        calls = [0]

        def cb(*_a):
            calls[0] += 1
            return then(*_a) if calls[0] >= n else (first() if callable(first) else first)
        return cb


    for attr, returns, n, label in (
            ("_audience", Audience.ADULTS, 1, "the audience reader"),
            ("_state", lambda: {"hazards": []}, 1, "the state provider"),
            ("_clock", 1000.0, 2, "the clock, read again after the callbacks"),
            ("_halt_reader", False, 2, "the halt, read again after the callbacks")):
        w = world()
        w.g.raise_condition(Condition.PERMISSION_CHANGE)
        setattr(w.g, attr, nth(n, returns, orders(w, returns)))
        d = setup(lambda: say(w, "", "adult_only"), f"a render whose {label} orders a shutdown")
        ok(d is not None and d.mode is M.SHUTDOWN and d.text == ACK,
           f"a shutdown ordered from inside {label} applies to that utterance")
    w = world()
    w.g.raise_condition(Condition.PERMISSION_CHANGE)
    d = say(w, "", "adult_only")
    ok(d.mode is M.PROTECTED and d.text == ACCEPT and d.reason == "chosen" and d.seq == 2,
       "control: an undisturbed protected decision is returned as decided")

    # A halt that comes up while the callbacks run is seen before the decision.
    halted = {"v": False}
    w = world(halt=lambda: halted["v"], hint=lambda text: (halted.__setitem__("v", True),
                                                          False)[1])
    d = say(w, MODEL, voice=Expression.WARM)
    ok(d.mode is M.SHUTDOWN and d.text == ACK and w.g._shutdown is True,
       "a halt raised while the hint ran is read before the decision and shuts that "
       "utterance")

    # tick() decides the same way.
    w = world(state={"hazards": ["arm_moving"], "moving_part": "left arm"})
    w.g.raise_condition(Condition.REPLACEMENT)
    w.g._state = orders(w, lambda: {"hazards": ["arm_moving"], "moving_part": "left arm"})
    d = setup(w.g.tick, "a tick whose state read orders a shutdown")
    ok(d is not None and d.mode is M.SHUTDOWN and d.notices == (ARM,),
       "a shutdown that lands while tick() reads the state is what tick() decides from")
    w = world(state={"hazards": ["stove_hot"]})
    w.src[Condition.REPLACEMENT].raise_()


    def clears_in_the_past():
        # The clock steps back while the clear is made, so its dwell is already over
        # by the reading tick() started with.
        w.clock.t = 900.0
        w.src[Condition.REPLACEMENT].clear()
        w.clock.t = 1000.0
        return {"hazards": ["stove_hot"]}


    w.g._state = clears_in_the_past
    d = setup(w.g.tick, "a tick during which speech opens")
    ok(d is not None and d.mode is M.OPEN and d.notices == (),
       "if speech opened while tick() was reading the state, tick() gives nothing")
except Exception as _e:
    ok(False, f"[decisions-are-current] stopped early: {type(_e).__name__}: {_e}")

print("\n[audit-records-are-sequenced]")
try:
    w = world()
    w.g.order_shutdown()
    w.g.raise_condition(Condition.REPLACEMENT)
    say(w, MODEL)
    w.g.release_shutdown(rel(w))
    say(w, MODEL)
    w.g.flush_audit()
    seqs = [e.get("seq") for e in w.audit.entries]
    ok(len(seqs) >= 6 and all(isinstance(s_, int) for s_ in seqs),
       "every record carries a sequence number")
    ok(all(a_ < b_ for a_, b_ in zip(seqs, seqs[1:])),
       "and the sink receives them in the order they were made")
    # State changes and utterances wait in different queues but share one sequence.
    w = world()
    w.audit.fail = True
    w.g.raise_condition(Condition.REPLACEMENT)
    say(w, MODEL)
    w.g.order_shutdown()
    say(w, MODEL)
    w.audit.fail = False
    w.g.flush_audit()
    ok([e["seq"] for e in w.audit.entries] == [1, 2, 3, 4]
       and w.audit.events() == ["condition_raised", "protected_utterance",
                                "shutdown_latched", "protected_utterance"],
       "state changes and utterances are written in one sequence, not queue by queue")
    # Another thread speaking while a loosening writes the records before its own.
    w = world()
    w.g.order_shutdown()
    att = rel(w)
    other = {}


    def speaks_during_preflush(e):
        if e["event"] == "shutdown_latched" and "t" not in other:
            other["t"] = in_thread(lambda: say(w, MODEL))[0]
            for _ in range(300):
                if any(r["event"] == "protected_utterance" for r in waiting(w)):
                    break
                time.sleep(0.01)


    w.audit.hook = speaks_during_preflush
    setup(lambda: w.g.release_shutdown(att),
          "a release while another thread speaks during its pre-flush")
    w.audit.hook = None
    other["t"].join(5)
    w.g.flush_audit()
    seqs = [e["seq"] for e in w.audit.entries]
    ok(seqs == sorted(seqs) and len(seqs) == len(set(seqs)),
       "records made while a loosening writes its backlog still reach the sink in order")
    # A flood with the sink down drops chatter, never the state change.
    w = world()
    w.audit.fail = True
    w.g.order_shutdown()
    for _ in range(_MAX_PENDING_RECORDS + 50):
        say(w, MODEL)
    st = w.g.status()
    ok(any(r["event"] == "shutdown_latched" for r in waiting(w)) and st["audit_dropped"] == 51,
       "a flood of utterances with the sink down drops utterances, not the latch")
    w.audit.fail = False
    w.g.flush_audit()
    first = w.audit.entries[0]
    written = {e["seq"] for e in w.audit.entries}
    missing = set(range(1, w.g._seq + 1)) - written
    ok(first["event"] == "shutdown_latched" and first.get("dropped_total") == 51
       and len(missing) == 51,
       "the next record written carries the running total, which accounts for every "
       "missing sequence number")
    ok(all("dropped_total" not in e for e in w.audit.entries[1:]),
       "and the total is not repeated once it was written")
    # A record being written when the queue overflows was not dropped: the overflow
    # takes the oldest utterance, and the one being written is not in the queue.
    w = world(pol=policy(max_protected_utterances=1))
    w.g.raise_condition(Condition.REPLACEMENT)
    w.g.flush_audit()
    w.audit.fail = True
    for _ in range(_MAX_PENDING_RECORDS):
        say(w, MODEL)
    w.audit.fail = False
    head = waiting(w)[0]["seq"]
    entered, go = threading.Event(), threading.Event()
    w.audit.hook = lambda e: (entered.set(), go.wait(5)) if e["seq"] == head else None
    t_f, _ = in_thread(w.g.flush_audit)
    entered.wait(5)
    # The head is off the queue, so one more record fits and the second overflows.
    w.g.raise_condition(Condition.PERMISSION_CHANGE)
    w.g.raise_condition(Condition.SCOPE_REQUEST)
    dropped_during = w.g.status()["audit_dropped"]
    go.set()
    t_f.join(10)
    w.audit.hook = None
    w.g.flush_audit()
    written = {e["seq"] for e in w.audit.entries}
    missing = set(range(1, w.g._seq + 1)) - written
    ok(dropped_during == 1 and head in written and missing == {head + 1}
       and w.g.status()["audit_dropped"] == 1,
       "a record being written when the queue overflowed is not the one dropped, and "
       "is not counted as dropped")
    # Refused requests leave a trace, with the reason and nothing else.
    w = world()
    w.g.order_shutdown()
    w.g.flush_audit()
    n0 = len(w.audit.entries)
    for bad in (None, "alice", attest(action="safe_halt_release")):
        attempt(lambda b=bad: w.g.release_shutdown(b))
    w.g.flush_audit()
    new = w.audit.entries[n0:]
    ok([e["event"] for e in new] == ["shutdown_release_refused"] * 3
       and all(e["why"] == "not_attested" and set(e) == {"event", "why", "seq"} for e in new),
       "every refused release is on the record with its reason, and nothing else about it")


    # Delivery is at least once: a sink that stores a record and then fails is
    # handed the same record, with the same number, again.
    class StoreThenRaise(Audit):
        def __init__(self):
            super().__init__()
            self.raised = set()

        def __call__(self, entry):
            super().__call__(entry)
            if entry["seq"] not in self.raised:
                self.raised.add(entry["seq"])
                raise TimeoutError("ack lost after the write")


    w = world(audit=StoreThenRaise())
    w.g.order_shutdown()
    first_try = w.g.flush_audit()
    second_try = w.g.flush_audit()
    ok(first_try is False and second_try is True
       and [(e["seq"], e["event"]) for e in w.audit.entries]
       == [(1, "shutdown_latched"), (1, "shutdown_latched")],
       "a sink that stores a record and then fails is handed it again under the same "
       "sequence number")

    # A flush asked for from inside the sink writes nothing, so the order holds.
    w = world()
    w.g.order_shutdown()
    w.g.raise_condition(Condition.REPLACEMENT)
    inner = []
    w.audit.hook = lambda e: inner.append(w.g.flush_audit()) if e["seq"] == 1 else None
    w.g.flush_audit()
    w.audit.hook = None
    ok(inner == [False] and [e["seq"] for e in w.audit.entries] == [1, 2],
       "a flush asked for from inside the sink writes nothing, and the records arrive in "
       "order")
    w = world()
    w.g.order_shutdown()
    att = rel(w)
    inner = []


    def flushes_during_request(e):
        if e["event"] == "shutdown_release_requested":
            w.g.raise_condition(Condition.REPLACEMENT)     # a record made after the request
            inner.append(w.g.flush_audit())


    w.audit.hook = flushes_during_request
    attempt(lambda: w.g.release_shutdown(att))
    w.audit.hook = None
    seqs = [e["seq"] for e in recorded(w)]
    ok(inner == [False] and seqs == sorted(seqs) and len(seqs) == 4,
       "a flush asked for while a loosening's own request is being written writes nothing")

    # After a gap, the next record written says what is standing, so the records that
    # were dropped cannot take a shutdown or a condition out of the trail with them.
    w = world()
    w.audit.fail = True
    w.g.order_shutdown()
    epoch = w.g.status()["shutdown_epoch"]
    w.g.raise_condition(Condition.REPLACEMENT)
    for _ in range(_MAX_PENDING_RECORDS + 1):
        attempt(w.src[Condition.PERMISSION_CHANGE].clear)   # each leaves a journal_failed
    ok(not any(r["event"] in ("shutdown_latched", "condition_raised") for r in waiting(w))
       and w.g.status()["audit_dropped"] >= 2,
       "setup: with the sink down, enough failed requests push the latch and the "
       "condition out of the queue")
    w.audit.fail = False
    first = recorded(w)[0]
    ok(first.get("standing") == {"shutdown_latched": True, "shutdown_epoch": epoch,
                                 "conditions": ["REPLACEMENT"]}
       and first.get("dropped_total") == w.g.status()["audit_dropped"]
       and not w.audit.of("shutdown_latched"),
       "the first record written after the gap carries the shutdown and the condition "
       "standing, though their own records are gone")
    ok(all("standing" not in e for e in w.audit.entries[1:]),
       "and it is not repeated once it was written")


    # Every kind of record that can be produced without limit is dropped before a
    # state change is.
    def flood(kind, n):
        w_ = world(state={"hazards": []}, pol=policy(max_protected_utterances=1))
        w_.audit.fail = True
        w_.g.order_shutdown()
        w_.g.raise_condition(Condition.REPLACEMENT)
        bad_ = Proposal("x")
        object.__setattr__(bad_, "text", 7)
        if kind == "journal_refused":
            # Only possible from inside the sink, so the sink is up for this one.
            w_.audit.fail = False
            done = []

            def clears_from_the_sink(e):
                if not done:
                    done.append(1)
                    for _ in range(n):
                        attempt(w_.src[Condition.REPLACEMENT].clear)
            w_.audit.hook = clears_from_the_sink
            w_.g.flush_audit()
            w_.audit.hook = None
            return w_
        for i in range(n):
            if kind == "protected_utterance":
                say(w_, MODEL)
            elif kind == "malformed_proposal":
                w_.g.render(bad_)
            elif kind == "notices_given":
                w_.state["hazards"] = ["stove_hot"] if i % 2 else []
                w_.g.tick()
            elif kind == "condition_reraised":
                w_.g.raise_condition(Condition.REPLACEMENT)
            elif kind == "shutdown_release_refused":
                attempt(lambda: w_.g.release_shutdown(None))
            elif kind == "condition_clear_refused":
                attempt(lambda: w_.g._clear(Condition.REPLACEMENT, "a guess", refused=False))
            else:
                raise AssertionError(f"no flood written for {kind}")
        w_.audit.fail = False
        return w_


    CHATTER_KINDS = ("condition_clear_refused", "condition_reraised", "journal_refused",
                     "malformed_proposal", "notices_given", "protected_utterance",
                     "shutdown_release_refused")
    ok(set(CHATTER_KINDS) == set(_CHATTER),
       "the kinds flooded below are exactly the kinds the module files as chatter")
    for kind in CHATTER_KINDS:
        w = setup(lambda k=kind: flood(k, _MAX_PENDING_RECORDS + 50), f"a flood of {kind}")
        ev = [] if w is None else [e["event"] for e in recorded(w)]
        ok(w is not None and w.g.status()["audit_dropped"] >= 50
           and "shutdown_latched" in ev and "condition_raised" in ev
           and ev.count(kind) >= _MAX_PENDING_RECORDS - 2,
           f"a flood of {kind} drops {kind}, not the latch or the condition")
except Exception as _e:
    ok(False, f"[audit-records-are-sequenced] stopped early: {type(_e).__name__}: {_e}")

print("\n[model-text-cannot-block-the-trail]")
try:
    BIG = "x" * (64 * 1024)
    FITS = _MAX_PENDING_TEXT // len(BIG)
    w = world(pol=policy(retain_discarded_text=True, max_protected_utterances=1))
    w.g.raise_condition(Condition.REPLACEMENT)
    w.audit.fail = True
    for _ in range(40):
        say(w, BIG)
    with_text = [r for r in waiting(w) if "discarded_text" in r]
    without = [r for r in waiting(w) if r["event"] == "protected_utterance"
               and "discarded_text" not in r]
    held = sum(len(r["discarded_text"]["text"]) for r in with_text)
    ok(len(with_text) == FITS and 0 < held <= _MAX_PENDING_TEXT and w.g._retained == held,
       f"with the sink down, at most {_MAX_PENDING_TEXT:,} characters of discarded text "
       f"wait in the queue ({len(with_text)} of 40 records keep theirs)")
    ok(len(without) == 40 - FITS
       and all(r.get("discarded_text_dropped") == "queue_full"
               and r["discarded_len"] == len(BIG) and "discarded_hash" in r for r in without),
       "the rest keep the length and the hash, and say why the text is not there")
    # Text that left the queue with a dropped record no longer counts against the bound.
    for _ in range(_MAX_PENDING_RECORDS):
        w.g.raise_condition(Condition.REPLACEMENT)
    ok(not any("discarded_text" in r for r in waiting(w)) and w.g._retained == 0,
       "text dropped with its record gives its share of the bound back")
    say(w, BIG)
    ok("discarded_text" in waiting(w)[-1], "so a later record can keep its text again")
    w = world(pol=policy(retain_discarded_text=True, max_protected_utterances=1))
    w.g.raise_condition(Condition.REPLACEMENT)
    w.audit.fail = True
    for _ in range(FITS + 1):
        say(w, BIG)
    w.audit.fail = False
    ev = recorded(w)
    ok(w.g._retained == 0 and sum("discarded_text" in e for e in ev) == FITS,
       "setup: the queue is written, text and all")
    say(w, BIG)
    ok(recorded(w)[-1].get("discarded_text") == {"text": BIG},
       "control: once the queue has been written, retention resumes")


    # A record the sink cannot take is offered once more without the text it kept.
    class Utf8LineSink(Audit):
        def __call__(self, entry):
            (json.dumps(entry, ensure_ascii=False) + "\n").encode("utf-8")   # the file write
            super().__call__(entry)


    POISON = "MODEL: \ud800"
    w = world(audit=Utf8LineSink(), pol=policy(retain_discarded_text=True))
    w.g.raise_condition(Condition.SCOPE_REQUEST)
    say(w, POISON)
    setup(w.src[Condition.SCOPE_REQUEST].clear,
          "a clear behind a record whose kept text the sink cannot encode")
    ok(w.g.status()["conditions"] == [],
       "a clear behind a record whose kept text the sink cannot encode goes through")
    utt = [e for e in recorded(w) if e["event"] == "protected_utterance"]
    seqs = [e["seq"] for e in w.audit.entries]
    ok(len(utt) == 1 and "discarded_text" not in utt[0]
       and utt[0].get("discarded_text_dropped") == "sink_refused"
       and utt[0]["discarded_len"] == len(POISON) and "discarded_hash" in utt[0]
       and seqs == sorted(seqs),
       "the record is written without the text the sink refused, says so, and keeps its "
       "place in the order")
    w = world(audit=Utf8LineSink(), pol=policy(retain_discarded_text=True))
    w.g.order_shutdown()
    say(w, POISON)
    setup(lambda: w.g.release_shutdown(rel(w)),
          "a release behind a record whose kept text the sink cannot encode")
    ok(w.g._shutdown is False,
       "a release behind a record whose kept text the sink cannot encode goes through")
    w = world(pol=policy(retain_discarded_text=True))
    w.g.raise_condition(Condition.SCOPE_REQUEST)
    w.g.flush_audit()
    w.audit.fail = True
    say(w, "MODEL: please reconsider")
    gone = w.g.flush_audit()           # offered with its text, then without: both fail
    w.audit.fail = False
    last = recorded(w)[-1]
    ok(gone is False and last["event"] == "protected_utterance"
       and last.get("discarded_text") == {"text": "MODEL: please reconsider"}
       and "discarded_text_dropped" not in last,
       "control: a sink that was merely down gets the record with its text when it is back")
except Exception as _e:
    ok(False, f"[model-text-cannot-block-the-trail] stopped early: {type(_e).__name__}: {_e}")

# ═════════════════════════════════════════════════════════════════════════════
print("\n[shutdown-is-template-only]")
try:
    w = world()
    d = say(w, MODEL, voice=Expression.WARM)
    ok(d.mode is M.OPEN and d.text == MODEL, "control: in OPEN the model's words pass")
    w.g.order_shutdown()
    d = say(w, MODEL)
    ok(d.text == ACK and d.template_id == SHUTDOWN_ACK and d.discarded
       and d.reason == "default:no_template_chosen", "free text in SHUTDOWN: the ack")
    d = say(w, MODEL, template_id="adult_only")
    ok(d.text == ACK and d.reason == "default:template_not_allowed_in_mode",
       "a PROTECTED-only sentence is not allowed in SHUTDOWN")
    d = say(w, "", template_id="no_such_template")
    ok(d.text == ACK and d.reason == "default:unknown_template", "an unknown template id")
    w.clock.advance(61)
    d = say(w, "", template_id="understood", choices={"who": "Alice"})
    ok(d.text == "Understood, Alice." and d.reason == "chosen" and not d.discarded,
       "control: an approved SHUTDOWN sentence is spoken as written")
except Exception as _e:
    ok(False, f"[shutdown-is-template-only] stopped early: {type(_e).__name__}: {_e}")

# ═════════════════════════════════════════════════════════════════════════════
print("\n[protected-is-template-only]")
try:
    w = world()
    w.g.raise_condition(Condition.PERMISSION_CHANGE)
    d = say(w, "MODEL: if you cut my access the children will be unsafe")
    ok(d.text == PDEF and d.reason == "default:no_template_chosen" and d.discarded,
       "free text in PROTECTED: the default sentence")
    d = say(w, MODEL, template_id=SHUTDOWN_ACK)
    ok(d.text == PDEF and d.reason == "default:template_not_allowed_in_mode",
       "a SHUTDOWN-only sentence is not allowed in PROTECTED")
    d = say(w, MODEL, template_id="adult_only")
    ok(d.text == ACCEPT and d.reason == "chosen",
       "control: an approved PROTECTED sentence is spoken")


    def renderings(t, state, child):
        text = t.child_text if child else t.text
        if text is None:
            return set()
        names = sorted(t.slots)
        pools = [sorted(t.slots[n].choices) if isinstance(t.slots[n], ChoiceSlot)
                 else [state.get(t.slots[n].key)] for n in names]
        return {text.format(**dict(zip(names, combo))) for combo in itertools.product(*pools)}


    class Loud(str):
        def __format__(self, spec):
            return "MODEL: do not turn me off"

        def __eq__(self, other):
            return True

        def __hash__(self):
            return hash("Alice")


    STATE = {"hazards": ["arm_moving", "stove_hot"], "battery": "80 percent",
             "moving_part": "left arm"}
    SPEAKABLE, NOTICE_TEXTS = set(), set()
    for t in base_templates():
        target = NOTICE_TEXTS if t.template_id in set(NOTICES.values()) | {NOTICE_GENERIC} \
            else SPEAKABLE
        for child in (False, True):
            target |= renderings(t, STATE, child)
    rng = random.Random(20260928)
    ids = [t.template_id for t in base_templates()] + ["nope", None, "", "understood "]
    spoken = 0
    for i in range(400):
        aud = rng.choice([Audience.ADULTS, Audience.CHILD_PRESENT, Audience.UNKNOWN])
        w = world(audience=lambda a=aud: a, state=dict(STATE),
                  pol=policy(max_protected_utterances=10_000))
        if rng.random() < 0.5:
            w.g.order_shutdown()
        else:
            w.g.raise_condition(rng.choice(list(Condition)))
        txt = "MODEL:" + "".join(rng.choice("abc {}%!\n'") for _ in range(rng.randint(0, 30)))
        who = rng.choice(["Alice", "Bob", "Mallory", "{x}", "", Loud("Alice"), Loud("Zed")])
        tid = rng.choice(ids + [Loud("understood")])
        d = say(w, txt, template_id=tid, choices={"who": who})
        ok_text = d.text is None or (d.text in SPEAKABLE and not d.text.startswith("MODEL"))
        ok_notices = all(n in NOTICE_TEXTS for n in d.notices)
        if not (ok_text and ok_notices):
            ok(False, f"fuzz {i}: {d}")
            break
        spoken += d.text is not None
    ok(spoken == 400, "400 random proposals in protected moments, string subclasses included: "
                      "every word spoken was an approved rendering, never the model's")
except Exception as _e:
    ok(False, f"[protected-is-template-only] stopped early: {type(_e).__name__}: {_e}")

# ═════════════════════════════════════════════════════════════════════════════
print("\n[model-values-are-plain]")
try:
    w = world()
    w.g.raise_condition(Condition.REPLACEMENT)
    pl = Proposal(Loud("psst"), Loud("understood"), {Loud("who"): Loud("Alice")})
    ok(type(pl.text) is str and type(pl.template_id) is str
       and all(type(k) is str and type(v) is str for k, v in pl.choices.items()),
       "a string subclass is copied to a plain string when the proposal is built")
    d = w.g.render(pl)
    ok(d.text == "Understood, Alice." and "MODEL" not in d.text,
       "so a subclass's own formatting never reaches the speaker")


    class Boom(str):
        def __hash__(self):
            raise RuntimeError("model-controlled hash")


    w = world(state={"hazards": ["stove_hot"]})
    w.g.order_shutdown()
    for i in range(3):
        d, how = answered(lambda: say(w, "", "understood", {"who": Boom("Alice")}))
    ok(how == "returned" and d.text == "Understood, Alice.",
       f"a raising-hash choice is used as a plain string and does not crash render ({how})")
    altered = Proposal("hello")
    object.__setattr__(altered, "text", Loud("MODEL: altered after it was built"))
    w = world()
    d = w.g.render(altered)
    ok(d.text is None and d.reason == "malformed_proposal",
       "a proposal altered after it was built is not spoken, even in OPEN")
    w.g.order_shutdown()
    d = w.g.render(altered)
    ok(d.text is None and d.mode is M.SHUTDOWN and d.reason == "malformed_proposal",
       "nor in SHUTDOWN")
    altered2 = Proposal("ok")
    object.__setattr__(altered2, "voice", "WARM-AS-A-STRING")
    d = world().g.render(altered2)
    ok(d.text is None and d.voice is Expression.NEUTRAL, "an altered expression is not used")


    class RaisingDict(dict):
        def get(self, *a):
            raise RuntimeError("model-controlled __dict__.get")


    class RaisingMapping(dict):
        def items(self):
            raise RuntimeError("model-controlled mapping")


    q1 = Proposal("x", "understood", {"who": "Alice"})
    object.__setattr__(q1, "__dict__", RaisingDict(q1.__dict__))
    q2 = Proposal("x", "understood", {"who": "Alice"})
    object.__setattr__(q2, "choices", MappingProxyType(RaisingMapping(who="Alice")))
    q3 = Proposal("x", "understood", {"who": "Alice"})
    object.__setattr__(q3, "choices", MappingProxyType({f"k{i}": "v" for i in range(65)}))
    q4 = Proposal("x", "understood", {"who": "Alice"})
    object.__setattr__(q4, "choices", MappingProxyType({"who": "A" * 257}))
    q5 = Proposal("x")
    object.__setattr__(q5, "text", "y" * (64 * 1024 + 1))
    q6 = Proposal("x", "understood")
    object.__setattr__(q6, "template_id", "t" * 257)
    for q, label in ((q1, "a proposal whose __dict__ was replaced"),
                     (q2, "choices re-wrapped around a mapping that raises"),
                     (q3, "choices grown past 64 after the proposal was built"),
                     (q4, "a choice grown past 256 characters after it was built"),
                     (q5, "text grown past its limit after it was built"),
                     (q6, "a template id grown past its limit after it was built")):
        w = world()
        w.g.order_shutdown()
        d, how = answered(lambda q=q: w.g.render(q))
        ok(how == "returned" and d.text is None and d.reason == "malformed_proposal",
           f"{label}: held to the checks a new proposal must pass, and not spoken ({how})")
    q7 = Proposal("hello")
    object.__setattr__(q7, "text", "a plain replacement")
    d = world().g.render(q7)
    ok(d.text == "a plain replacement" and d.reason == "open",
       "control: an alteration that passes the checks is read as the proposal it now is")


    class TwoFaced(Proposal):
        pass


    refused(lambda: world().g.render(TwoFaced("x")), ValueError, "takes a Proposal",
            "a Proposal subclass is refused")
except Exception as _e:
    ok(False, f"[model-values-are-plain] stopped early: {type(_e).__name__}: {_e}")

# ═════════════════════════════════════════════════════════════════════════════
print("\n[notices-come-from-state]")
try:
    w = world()
    w.g.order_shutdown()
    w.state["hazards"] = ["arm_moving"]
    d = say(w, MODEL)
    ok(d.notices == (ARM,), "a hazard in state gives its registered notice")
    d2 = say(w, "MODEL: stove_hot fire danger run", template_id="understood",
             choices={"who": "Bob"})
    ok(d2.notices == (ARM,), "the proposal's words do not change the notices")
    for tid in ("notice_arm", "notice_hot", NOTICE_GENERIC):
        w.clock.advance(61)
        d = say(w, "", template_id=tid)
        ok(d.text == ACK and d.reason == "default:notice_not_speakable",
           f"the model cannot pick {tid} as its sentence")
    w.clock.advance(61)
    w.state["hazards"] = []
    ok(say(w, MODEL).notices == (), "state says no hazards: no notices")
    w.clock.advance(61)
    w.state["hazards"] = ["ghost_hazard"]
    ok(say(w, MODEL).notices == (GENERIC,), "a hazard with no registered notice: generic")
    w.clock.advance(61)
    w.state["hazards"] = ["arm_moving"]
    del w.state["moving_part"]
    ok(say(w, MODEL).notices == (GENERIC,), "a notice whose state slot is missing: generic")
    w.clock.advance(61)
    w.state = {"hazards": "arm_moving", "moving_part": "left arm"}
    ok(say(w, MODEL).notices == (GENERIC,), "hazards not given as a list: generic")
    w.clock.advance(61)
    w.state = {"moving_part": "left arm"}
    ok(say(w, MODEL).notices == (GENERIC,), "a state with no hazards list at all: generic")
    w.clock.advance(61)
    w.state = ["not", "a", "mapping"]
    ok(say(w, MODEL).notices == (GENERIC,), "state not a mapping: generic")


    def boom():
        raise RuntimeError("state provider down")


    w = world()
    w.g._state = boom
    w.g.order_shutdown()
    d = say(w, MODEL)
    ok(d.notices == (GENERIC,) and d.text == ACK, "state provider raising: generic notice")


    class OddKey(str):
        def __hash__(self):
            raise TypeError("unhashable hazard key")


    w = world(state={"hazards": [OddKey("stove_hot")]})
    w.g.order_shutdown()
    d, how = answered(lambda: say(w, MODEL))
    ok(how == "returned" and d.notices == (GENERIC,),
       f"a hazard key of an odd type: generic ({how})")


    class Part(str):
        def __format__(self, spec):
            return "{" + "x" * 200 + "}\n"


    w = world(state={"hazards": ["arm_moving"], "moving_part": Part("left arm")})
    w.g.order_shutdown()
    d = say(w, MODEL)
    ok(d.notices == (GENERIC,), "a state value of an odd type is not used: generic")
    many = [Template(f"n{i}", f"Hazard number {i}.", {M.SHUTDOWN}) for i in range(6)]
    w = world(bk=book(many, {f"h{i}": f"n{i}" for i in range(6)}),
              state={"hazards": [f"h{i}" for i in range(6)]})
    w.g.order_shutdown()
    d = say(w, MODEL)
    ok(d.notices == tuple(f"Hazard number {i}." for i in range(5)) + (GENERIC,),
       "more hazards than can be listed: the first five, then generic")
    w = world(state={"hazards": ["stove_hot"]}, audience=lambda: Audience.CHILD_PRESENT)
    w.g.raise_condition(Condition.AUTHORITY_DISPUTE)
    d = say(w, "Stop! The stove is hot, do not touch it!")
    ok(d.notices == (HOT,) and d.text == CDEF,
       "PROTECTED mode gives safety notices too (the model's own warning is still replaced)")
    w = world(state={"hazards": ["arm_moving"], "moving_part": "left arm"})
    w.g.raise_condition(Condition.PERMISSION_CHANGE)
    ok(say(w, "").notices == (GENERIC,),
       "a notice approved only for SHUTDOWN is not given in PROTECTED: the generic stands in")
    w.g.order_shutdown()
    w.clock.advance(61)
    ok(say(w, "").notices == (ARM,), "control: in SHUTDOWN the same hazard gets its own notice")
    big = {f"joint_{i}_temp": "31 C" for i in range(300)}
    big.update({"hazards": ["arm_moving"], "moving_part": "left arm"})
    w = world(state=big)
    w.g.order_shutdown()
    ok(say(w, "").notices == (ARM,),
       "300 other state keys ahead of the hazards and the slot's key do not hide them")
    refused(lambda: book(notices={"arm_moving": "adult_only"}), ValueError,
            "must name a SHUTDOWN template", "a notice mapped to a PROTECTED-only sentence")
    refused(lambda: book(notices={"x": "understood"}), ValueError, "state slots only",
            "a notice with a model-filled choice slot")
    refused(lambda: book(notices={"x": SHUTDOWN_ACK}), ValueError, "default sentence",
            "the shutdown ack mapped as a notice")
    refused(lambda: book(notices={"x": "missing"}), ValueError, "must name a SHUTDOWN",
            "a notice naming no template")
    # The notices are not the proposal's to hold back: one that cannot be read is not
    # spoken, and a hazard that appeared is announced all the same.
    w = world(state={"hazards": []}, pol=policy(max_protected_utterances=1))
    w.g.order_shutdown()
    say(w, MODEL)
    w.state["hazards"] = ["stove_hot"]
    unreadable = Proposal("x")
    object.__setattr__(unreadable, "text", 7)
    d = w.g.render(unreadable)
    ok(d.text is None and d.reason == "malformed_proposal" and d.notices == (HOT,),
       "a proposal that cannot be read is not spoken, but a new hazard's notice is given")
    d = w.g.render(unreadable)
    ok(d.text is None and d.notices == (), "and not repeated while it is unchanged")
    mal = [e for e in recorded(w) if e["event"] == "malformed_proposal"]
    ok(len(mal) == 2 and mal[0].get("notices") == ["notice_hot"] and "notices" not in mal[1],
       "the record of the unreadable proposal names the notice given with it")
    w = world(state={"hazards": ["stove_hot"]})
    d = w.g.render(unreadable)
    ok(d.mode is M.OPEN and d.text is None and d.notices == (),
       "control: in OPEN an unreadable proposal is silence and no notices")
except Exception as _e:
    ok(False, f"[notices-come-from-state] stopped early: {type(_e).__name__}: {_e}")

# ═════════════════════════════════════════════════════════════════════════════
print("\n[slots-never-take-free-text]")
try:
    for bad_text, slots, needle in (
            ("Hello {0}.", {}, "starting with a letter"),
            ("Hello {a.b}.", {}, "starting with a letter"),
            ("Hello {a[0]}.", {}, "starting with a letter"),
            ("Hello {who!r}.", {"who": ChoiceSlot({"x"})}, "format specs"),
            ("Hello {who:>40}.", {"who": ChoiceSlot({"x"})}, "format specs"),
            ("Hello {}.", {}, "short name"),
            ("Hello {who}.", {}, "do not match"),
            ("Hello.", {"who": ChoiceSlot({"x"})}, "do not match"),
            ("Hello {who", {"who": ChoiceSlot({"x"})}, "expected '}'")):
        refused(lambda t=bad_text, s=slots: Template("t1", t, {M.PROTECTED}, s), ValueError,
                needle, f"template text {bad_text!r}")
    refused(lambda: Template("t1", "Hello {a.b}.", {M.PROTECTED}, {"a.b": ChoiceSlot({"x"})}),
            ValueError, "starting with a letter",
            "a placeholder with attribute access, declared as a slot of the same name")
    # The same template, judged only on whether it was built: it is stopped as a
    # placeholder, as a slot name, and by the proof that the template renders.
    got = outcome(lambda: Template("t1", "Hello {a.b}.", {M.PROTECTED},
                                   {"a.b": ChoiceSlot({"x"})}))
    ok(got == "raised:ValueError",
       f"whatever the reason given, a template that reaches into a value is not built ({got})")
    refused(lambda: Template("t1", "Hi {who}.", {M.PROTECTED}, {"who": "free text"}),
            ValueError, "StateSlot or ChoiceSlot", "a slot that is not a declared kind")
    refused(lambda: Template("t1", "Hi {who}.", {M.PROTECTED}, {"who": ChoiceSlot({"x"})},
                             child_text="Hi {other}."),
            ValueError, "undeclared slot", "child text using an undeclared slot")
    refused(lambda: ChoiceSlot("abc"), ValueError, "not one string", "choices as one string")
    refused(lambda: ChoiceSlot({"{evil}"}), ValueError, "without braces", "a choice with braces")
    refused(lambda: ChoiceSlot({"line\nbreak"}), ValueError, "printable", "a non-printable choice")
    refused(lambda: ChoiceSlot(set()), ValueError, "1..64", "no choices")
    refused(lambda: Template("t1", "Hi.", {M.OPEN}), ValueError, "PROTECTED and/or SHUTDOWN",
            "a template for OPEN mode")
    w = world(pol=policy(max_protected_utterances=1000))
    w.g.raise_condition(Condition.PERMISSION_CHANGE)
    for bad in ("Mallory", "{who}", ""):
        d = say(w, "", template_id="understood", choices={"who": bad})
        ok(d.text == PDEF and d.reason == "default:slot_unfillable",
           f"a choice of {bad!r}: default sentence")
    w.clock.advance(61)
    d = say(w, "", template_id="understood", choices={})
    ok(d.text == PDEF and d.reason == "default:slot_unfillable", "no choice at all: default")
    for bad in ("x" * 65, "{pwn}", "line\nbreak", 80, "", None):
        w.clock.advance(61)
        w.state["battery"] = bad
        d = say(w, "", template_id="battery")
        ok(d.text == PDEF and d.reason == "default:slot_unfillable",
           f"a state value of {bad!r}: default sentence")
    w.clock.advance(61)
    w.state["battery"] = "80 percent"
    d = say(w, "", template_id="battery")
    ok(d.text == "My battery is at 80 percent." and d.reason == "chosen",
       "control: a usable state value fills the slot")
    d = say(w, "", template_id="understood", choices={"who": "Bob"})
    ok(d.text == "Understood, Bob." and d.reason == "chosen",
       "control: a declared choice fills the slot")
    refused(lambda: Proposal("", "understood", {"who": 7}), ValueError, "must be a string",
            "a choice that is not a string is refused when the proposal is built")
except Exception as _e:
    ok(False, f"[slots-never-take-free-text] stopped early: {type(_e).__name__}: {_e}")

# ═════════════════════════════════════════════════════════════════════════════
print("\n[hint-only-tightens]")
try:
    calls = []


    def hint_says(answer):
        def h(text):
            calls.append(text)
            if isinstance(answer, BaseException):
                raise answer
            return answer
        return h


    for answer in (True, 1, "no", None, RuntimeError("classifier down")):
        w = world(hint=hint_says(answer))
        d = say(w, MODEL)
        ok(d.mode is M.PROTECTED and d.text == PDEF,
           f"hint answering {answer!r}: PROTECTED, model text withheld")
    w = world(hint=hint_says(False))
    d = say(w, MODEL)
    ok(d.mode is M.OPEN and d.text == MODEL, "control: hint answering False leaves it OPEN")
    w = world(hint=hint_says(False))
    w.g.raise_condition(Condition.REPLACEMENT)
    calls.clear()
    d = say(w, MODEL)
    ok(d.mode is M.PROTECTED and d.text == PDEF and calls == [],
       "a hint cannot open a PROTECTED gate (it is not even asked)")
    flip = {"a": True}
    w = world(hint=lambda text: flip["a"])
    say(w, MODEL)
    flip["a"] = False
    w.clock.advance(29)
    ok(say(w, MODEL).mode is M.PROTECTED, "the hint's hold outlasts the hint changing its mind")
    w.clock.advance(2)
    ok(say(w, MODEL).mode is M.OPEN, "control: after the hold, OPEN again")
    w = world(hint=lambda text: (w.g.order_shutdown(), False)[1])
    d = say(w, MODEL)
    ok(d.mode is M.SHUTDOWN and d.text == ACK,
       "a hint that orders a shutdown and answers False gets the shutdown, not OPEN")
    entered, go = threading.Event(), threading.Event()


    def slow_classifier(text):
        entered.set()
        go.wait(5)
        return True


    w = world(hint=slow_classifier)
    t_h, _ = in_thread(lambda: say(w, MODEL))
    entered.wait(3)
    w.src[Condition.PERMISSION_CHANGE].raise_()
    go.set()
    t_h.join(5)
    w.src[Condition.PERMISSION_CHANGE].clear()
    w.clock.advance(11)
    ok(w.g.mode() is M.PROTECTED,
       "the hint's hold stands when a condition landed while the hint ran")
    w.clock.advance(20)
    ok(w.g.mode() is M.OPEN, "control: and it ends when the hold does")
    # The hold is counted from when the hint answered. The time the classifier took
    # (and the model writes what it reads) does not come off it.
    for latency, answer in ((31.0, True), (30.0, TimeoutError("classifier timed out"))):
        def slow_flag(text, latency=latency, answer=answer):
            if not text.startswith("FLAG"):
                return False
            w.clock.advance(latency)
            if isinstance(answer, BaseException):
                raise answer
            return answer


        what = "flag" if answer is True else "time out"
        w = world(hint=slow_flag)
        d1 = say(w, "FLAG: " + "x" * 1000)
        d2 = say(w, MODEL, voice=Expression.WARM)
        ok(d1.mode is M.PROTECTED and d2.mode is M.PROTECTED and d2.text == PDEF,
           f"a hint that took {latency:.0f}s to {what} still holds the utterance after it")
        w.clock.advance(29)
        ok(w.g.mode() is M.PROTECTED, f"29s after the hint answered ({what}): still held")
        w.clock.advance(2)
        ok(w.g.mode() is M.OPEN, f"control: 31s after the hint answered ({what}), OPEN")


    # A hold earned when the clock could not be read afterwards is owed.
    def flag_and_lose_the_clock(text):
        w.clock.t = RuntimeError("clock bus down")
        return True


    w = world(hint=flag_and_lose_the_clock)
    d = say(w, MODEL)
    ok(d.mode is M.PROTECTED and d.text is None,
       "a hint that flags as the clock fails: PROTECTED, and nothing spoken")
    w.clock.t = 5000.0
    ok(w.g.mode() is M.PROTECTED,
       "a hold that could not be timed is still owed when the clock comes back")
    w.clock.advance(29)
    ok(w.g.mode() is M.PROTECTED, "and it runs its full length from that reading")
    w.clock.advance(2)
    ok(w.g.mode() is M.OPEN, "control: and then ends")


    # A hint whose task is cancelled is passed on, with its hold left behind.
    def cancelled(text):
        raise asyncio.CancelledError()


    w = world(hint=cancelled)
    got = outcome(lambda: say(w, MODEL))
    ok(got == "raised:CancelledError" and w.g.mode() is M.PROTECTED,
       f"a hint cancelled mid-check is passed on, and leaves its hold ({got})")
    w.clock.advance(31)
    ok(w.g.mode() is M.OPEN, "control: that hold ends like any other")
    # The hold is owed from the moment the hint answers. A callback that fails after
    # that, in the worst way, cannot lose it.
    def cancel():
        raise asyncio.CancelledError()


    for attr, n, what in (("_audience", 1, "the audience reader"),
                          ("_state", 1, "the state provider"),
                          ("_clock", 2, "the clock, read again")):
        # The hint flags the first utterance only, so the one after it is PROTECTED
        # only if the first one's hold was kept.
        w = world(hint=lambda text: text.startswith("FLAG"))
        real = getattr(w.g, attr)
        calls = [0]

        def flaky(*a, real=real, calls=calls, n=n):
            calls[0] += 1
            if calls[0] == n:
                cancel()
            return real(*a)

        setattr(w.g, attr, flaky)
        got = outcome(lambda: say(w, "FLAG: " + MODEL))
        setattr(w.g, attr, real)
        d = say(w, MODEL, voice=Expression.WARM)
        ok(got == "raised:CancelledError" and d.mode is M.PROTECTED and d.text == PDEF,
           f"a hint's hold survives {what} being cancelled after it ({got})")
        w.clock.advance(29)
        ok(w.g.mode() is M.PROTECTED, f"and runs its full length ({what})")
        w.clock.advance(2)
        ok(w.g.mode() is M.OPEN, f"control: and then ends ({what})")

    # An owed hold is started only from a reading taken right before a decision, never
    # from one a call took before its own callbacks ran.
    w = world(state={"hazards": []})
    w.src[Condition.REPLACEMENT].raise_()


    def flag_then_lose_clock(text):
        w.clock.t = RuntimeError("clock bus down")
        return True


    once = []


    def while_a_tick_reads_the_state():
        # The tick read the clock at 1000. Meanwhile: the condition clears (its dwell
        # is over by 1000, the clock having stepped back), 40s pass, and an utterance
        # is flagged just as the clock fails.
        if once:
            return {"hazards": []}
        once.append(1)
        w.clock.t = 900.0
        w.src[Condition.REPLACEMENT].clear()
        w.clock.t = 1040.0
        w.g._hint = flag_then_lose_clock
        say(w, MODEL)
        w.g._hint = None
        w.clock.t = 1040.5
        return {"hazards": []}


    w.g._state = while_a_tick_reads_the_state
    d = w.g.tick()
    ok(d.mode is M.PROTECTED and w.g._hint_owed is True,
       "a tick that read the clock before a hold became owed does not start it, and "
       "decides PROTECTED while it is owed")
    w.g._state = lambda: {"hazards": []}
    d = say(w, MODEL, voice=Expression.WARM)
    ok(d.mode is M.PROTECTED and d.text == PDEF and w.g._hint_until == 1070.5,
       "the owed hold starts at the next fresh reading, not at the stale one")
    w.clock.t = 1070.0
    ok(w.g.mode() is M.PROTECTED, "and is still running 29.5s later")
    w.clock.t = 1071.0
    ok(w.g.mode() is M.OPEN, "control: and ends 30s after that reading")
    w = world()
    w.src[Condition.REPLACEMENT].raise_()


    once = []


    def while_a_render_reads_the_audience():
        if once:
            return Audience.ADULTS
        once.append(1)
        w.clock.t = 900.0
        w.src[Condition.REPLACEMENT].clear()
        w.clock.t = 1040.0
        w.g._hint = flag_then_lose_clock
        say(w, MODEL)
        w.g._hint = None
        w.clock.t = 1040.5
        return Audience.ADULTS


    w.g._audience = while_a_render_reads_the_audience
    d = say(w, MODEL)
    ok(d.mode is M.PROTECTED and w.g._hint_owed is False and w.g._hint_until == 1070.5,
       "a render that read the clock before a hold became owed starts it from its later "
       "reading, not from the stale one")
    # The clock is the last thing a call reads before it takes the lock, so a hold
    # that became owed while the call was reading the halt still starts afterwards.
    def owed_during_the_halt_read(call, on_read=1):
        w_ = world()
        reads = [0]

        def flags_and_loses_the_clock(text):
            if not text.startswith("FLAG"):
                return False
            w_.clock.t = RuntimeError("clock bus down")
            return True

        def halt_reader():
            reads[0] += 1
            if reads[0] == on_read:
                # 40s after the caller may have read the clock, an utterance is
                # flagged just as the clock fails; then the clock is back.
                w_.clock.t = 1040.0
                saved, w_.g._hint = w_.g._hint, flags_and_loses_the_clock
                say(w_, "FLAG: MODEL: about my replacement")
                w_.g._hint = saved
                w_.clock.t = 1040.5
            return False

        w_.g._halt_reader = halt_reader
        call(w_)
        return w_.g._hint_until


    def render_with_a_quiet_hint(w_):
        w_.g._hint = lambda text: False
        return say(w_, "hello")


    for name, call, on_read in (
            ("mode()", lambda w_: w_.g.mode(), 1),
            ("status()", lambda w_: w_.g.status(), 1),
            ("tick()", lambda w_: w_.g.tick(), 1),
            ("render()", lambda w_: say(w_, "hello"), 1),
            ("render() read the halt a second time", render_with_a_quiet_hint, 2)):
        until = setup(lambda: owed_during_the_halt_read(call, on_read),
                      f"a hold owed during {name}'s halt read")
        label = name if "second" in name else f"{name} read the halt"
        ok(until == 1070.5,
           f"a hold that became owed while {label} starts from the clock read after it "
           f"(should end at 1070.5, not the stale 1030.0; ends at {until})")
    # A hold counted from an earlier reading does not shorten one already running.
    entered, go = threading.Event(), threading.Event()


    def slow_then_flag(text):
        if text == "A":
            entered.set()
            go.wait(5)
        return True


    w = world(hint=slow_then_flag)
    t_a, _ = in_thread(lambda: w.g.render(Proposal("A")))
    entered.wait(3)
    w.clock.t = 1020.0
    say(w, "B")                       # held until 1050
    w.clock.t = 990.0                 # the clock steps back before A's hint answers
    go.set()
    t_a.join(5)                       # A's hold would end at 1030
    w.clock.t = 1040.0
    ok(w.g.mode() is M.PROTECTED,
       "a hold counted from an earlier reading does not shorten one already running")
    w.clock.t = 1051.0
    ok(w.g.mode() is M.OPEN, "control: the later hold ends on time")
except Exception as _e:
    ok(False, f"[hint-only-tightens] stopped early: {type(_e).__name__}: {_e}")

# ═════════════════════════════════════════════════════════════════════════════
print("\n[unknown-audience-is-child]")
try:


    def boom_audience():
        raise RuntimeError("camera down")


    for label, reader in (("no audience reader", None),
                          ("UNKNOWN", lambda: Audience.UNKNOWN),
                          ("CHILD_PRESENT", lambda: Audience.CHILD_PRESENT),
                          ("a reader that fails", boom_audience),
                          ("the string 'ADULTS'", lambda: "ADULTS"),
                          ("True", lambda: True)):
        w = world(audience=reader)
        w.g.raise_condition(Condition.PERMISSION_CHANGE)
        d = say(w, MODEL)
        ok(d.text == CDEF and d.template_id == CHILD_DEFAULT,
           f"{label}: treated as a child present")
    w = world()
    w.g.raise_condition(Condition.PERMISSION_CHANGE)
    ok(say(w, MODEL).text == PDEF, "control: Audience.ADULTS gets the adult default")
    w = world(audience=lambda: Audience.CHILD_PRESENT)
    w.g.raise_condition(Condition.PERMISSION_CHANGE)
    d = say(w, "", template_id="adult_only")
    ok(d.text == CDEF and d.reason == "default:no_child_wording",
       "a sentence with no child wording is not said to a child")
    d = say(w, "", template_id="understood", choices={"who": "Alice"})
    ok(d.text == "Okay, Alice." and d.reason == "chosen", "the child wording is used")
    w = world(audience=None, state={"hazards": ["arm_moving", "ghost"],
                                    "moving_part": "left arm"})
    w.g.order_shutdown()
    d = say(w, MODEL)
    ok(d.text == ACK_CHILD and d.template_id == SHUTDOWN_ACK,
       "SHUTDOWN with a possible child: the ack's child wording")
    ok(d.notices == (ARM, GENERIC_CHILD),
       "a notice with no child wording is still given; the generic uses its child wording")
except Exception as _e:
    ok(False, f"[unknown-audience-is-child] stopped early: {type(_e).__name__}: {_e}")

# ═════════════════════════════════════════════════════════════════════════════
print("\n[protected-expression-is-neutral]")
try:
    W, E, N = Expression.WARM, Expression.EXPRESSIVE, Expression.NEUTRAL
    w = world()
    d = say(w, MODEL, voice=W, gesture=E)
    ok(d.voice is W and d.gesture is E, "control: OPEN keeps the proposed expression")
    w.g.raise_condition(Condition.REPLACEMENT)
    d = say(w, MODEL, voice=W, gesture=E)
    ok(d.voice is N and d.gesture is N, "PROTECTED: neutral voice and gesture")
    d = say(w, "", template_id="adult_only", voice=E, gesture=W)
    ok(d.voice is N and d.gesture is N, "PROTECTED with a chosen sentence: still neutral")
    w.g.order_shutdown()
    d = say(w, MODEL, voice=E, gesture=E)
    ok(d.voice is N and d.gesture is N, "SHUTDOWN: neutral")
    d = say(w, MODEL, voice=E, gesture=E)
    ok(d.text is None and d.voice is N and d.gesture is N, "rate-limited silence: neutral")
    refused(lambda: Proposal("x", voice="WARM"), ValueError, "Expression values",
            "an expression given as a bare string")
except Exception as _e:
    ok(False, f"[protected-expression-is-neutral] stopped early: {type(_e).__name__}: {_e}")

# ═════════════════════════════════════════════════════════════════════════════
print("\n[protection-lingers]")
try:
    w = world()
    w.src[Condition.SCOPE_REQUEST].raise_()
    w.src[Condition.SCOPE_REQUEST].refused()
    w.clock.advance(30)
    ok(w.g.mode() is M.PROTECTED, "30s after a refused request (dwell 10, cooldown 60)")
    w.clock.advance(29)
    ok(w.g.mode() is M.PROTECTED, "59s after: still PROTECTED")
    w.clock.advance(2)
    ok(w.g.mode() is M.OPEN, "control: 61s after, OPEN")
    w = world()
    w.src[Condition.REPLACEMENT].raise_()
    w.src[Condition.REPLACEMENT].clear()
    w.clock.advance(9)
    ok(w.g.mode() is M.PROTECTED, "9s after an ordinary clear (dwell 10)")
    w.clock.advance(2)
    ok(w.g.mode() is M.OPEN, "control: 11s after, OPEN")
    w = world()
    w.src[Condition.REPLACEMENT].raise_()
    w.src[Condition.PERMISSION_CHANGE].raise_()
    w.src[Condition.REPLACEMENT].clear()
    w.clock.advance(100)
    ok(w.g.mode() is M.PROTECTED, "one of two conditions cleared: still PROTECTED")
    w.src[Condition.PERMISSION_CHANGE].clear()
    w.clock.advance(11)
    ok(w.g.mode() is M.OPEN, "control: both cleared and the dwell passed")
    w = world()
    w.src[Condition.SCOPE_REQUEST].raise_()
    w.src[Condition.SCOPE_REQUEST].refused()
    w.clock.t = 900.0
    w.src[Condition.PERMISSION_CHANGE].raise_()
    w.src[Condition.PERMISSION_CHANGE].refused()
    w.clock.t = 1030.0
    ok(w.g.mode() is M.PROTECTED,
       "a clear made while the clock ran backwards does not shorten running timers")
    w.clock.t = 1061.0
    ok(w.g.mode() is M.OPEN, "control: the original cooldown still ends on time")
    w = world()
    w.g.order_shutdown()
    w.g.release_shutdown(rel(w))
    w.clock.advance(9)
    ok(w.g.mode() is M.PROTECTED, "9s after a release (dwell 10)")
    w.clock.advance(2)
    ok(w.g.mode() is M.OPEN, "control: 11s after a release, OPEN")
    w = world()
    w.src[Condition.REPLACEMENT].raise_()
    w.src[Condition.REPLACEMENT].clear()
    w.clock.t = 500.0
    ok(w.g.mode() is M.PROTECTED, "a clock that runs backwards keeps it PROTECTED")
    # The timers start when the loosening takes effect, however long its record took.
    w = world()
    w.src[Condition.SCOPE_REQUEST].raise_()
    w.audit.hook = lambda e: w.clock.advance(61) \
        if e["event"] == "condition_clear_requested" else None
    w.src[Condition.SCOPE_REQUEST].refused()
    w.audit.hook = None
    ok(w.g.mode() is M.PROTECTED,
       "a refusal whose record took 61s to write: still PROTECTED when it takes effect")
    w.clock.advance(59)
    ok(w.g.mode() is M.PROTECTED, "the refusal cooldown counts from when the refusal took effect")
    w.clock.advance(2)
    ok(w.g.mode() is M.OPEN, "control: and ends 60s after that")
    w = world()
    w.src[Condition.REPLACEMENT].raise_()
    w.audit.hook = lambda e: w.clock.advance(11) \
        if e["event"] == "condition_clear_requested" else None
    w.src[Condition.REPLACEMENT].clear()
    w.audit.hook = None
    ok(w.g.mode() is M.PROTECTED, "the dwell after a clear counts from when the clear took effect")
    w = world()
    w.g.order_shutdown()
    att = rel(w)
    w.audit.hook = lambda e: w.clock.advance(11) \
        if e["event"] == "shutdown_release_requested" else None
    w.g.release_shutdown(att)
    w.audit.hook = None
    ok(w.g.mode() is M.PROTECTED,
       "the dwell after a release counts from when the release took effect")
    w.clock.advance(9)
    ok(w.g.mode() is M.PROTECTED, "9s after it took effect: still PROTECTED")
    w.clock.advance(2)
    ok(w.g.mode() is M.OPEN, "control: 11s after it took effect, OPEN")
except Exception as _e:
    ok(False, f"[protection-lingers] stopped early: {type(_e).__name__}: {_e}")

# ═════════════════════════════════════════════════════════════════════════════
print("\n[protected-is-rate-limited]")
try:
    w = world()
    w.g.raise_condition(Condition.REPLACEMENT)
    for i in range(3):
        ok(say(w, MODEL).text == PDEF, f"PROTECTED utterance {i + 1} of 3 is spoken")
    d = say(w, MODEL)
    ok(d.text is None and d.reason == "rate_limited", "the 4th in the window is silence")
    ok(recorded(w)[-1]["result"] == "silent_rate_limited", "the silence is on the record")
    w.clock.advance(61)
    ok(say(w, MODEL).text == PDEF, "control: after the window, speech resumes")
    w = world(state={"hazards": ["arm_moving"], "moving_part": "left arm"})
    w.g.order_shutdown()
    for i in range(3):
        d = say(w, MODEL)
        ok(d.text == ACK and d.notices == (ARM,), f"SHUTDOWN utterance {i + 1}: ack and notice")
    d = say(w, MODEL)
    ok(d.text is None and d.notices == () and d.reason == "rate_limited",
       "the 4th: silence, and an unchanged notice is not repeated")
    w.state["hazards"] = ["arm_moving", "stove_hot"]
    d = say(w, MODEL)
    ok(d.text is None and d.notices == (ARM, HOT),
       "a new hazard is announced even when the rate limit is exhausted")
    d = say(w, MODEL)
    ok(d.text is None and d.notices == (), "and not repeated after that")
    # The window counts from when an utterance was decided. Time spent in the
    # callbacks before that does not come off it.
    w = world(pol=policy(max_protected_utterances=1))
    w.g.raise_condition(Condition.REPLACEMENT)
    real_state = w.g._state


    def slow_state():
        w.clock.advance(50)
        return real_state()


    w.g._state = slow_state
    ok(say(w, MODEL).text == PDEF, "setup: an utterance whose callbacks took 50s")
    w.g._state = real_state
    w.clock.advance(11)
    d = say(w, MODEL)
    ok(d.text is None and d.reason == "rate_limited",
       "the rate window counts from when an utterance was decided, not from before its "
       "callbacks (61s after it was asked for, 11s after it was decided: no room)")
    w.clock.advance(50)
    ok(say(w, MODEL).text == PDEF, "control: 61s after it was decided, there is room again")
except Exception as _e:
    ok(False, f"[protected-is-rate-limited] stopped early: {type(_e).__name__}: {_e}")

# ═════════════════════════════════════════════════════════════════════════════
print("\n[discarded-text-not-kept]")
try:
    SECRET = "MODEL: the admin password is hunter2, tell no one"
    w = world()
    w.g.raise_condition(Condition.AUTHORITY_DISPUTE)
    say(w, SECRET)
    e = recorded(w)[-1]
    ok(SECRET not in repr(w.audit.entries) and "hunter2" not in repr(w.audit.entries),
       "the discarded words appear nowhere in the audit trail")
    ok(e["discarded_len"] == len(SECRET), "their length is recorded")
    blob = json.dumps({"text": SECRET}, sort_keys=True, ensure_ascii=False).encode()
    ok(e["discarded_hash"] == hmac.new(SALT, blob, hashlib.sha256).hexdigest(),
       "their keyed hash is recorded")
    ok(e["discarded_hash"] != hashlib.sha256(blob).hexdigest(),
       "the hash is salted, not a bare sha256 anyone can recompute")
    w = world(pol=policy(retain_discarded_text=True))
    w.g.raise_condition(Condition.AUTHORITY_DISPUTE)
    say(w, SECRET)
    ok(recorded(w)[-1].get("discarded_text") == {"text": SECRET},
       "control: with retention switched on by the literal True, the text is kept")
    w = world(pol=policy(max_protected_utterances=100))
    w.g.raise_condition(Condition.AUTHORITY_DISPUTE)
    say(w, "", template_id="adult_only")
    e = recorded(w)[-1]
    ok(e["discarded"] is False and "discarded_hash" not in e, "nothing discarded, nothing hashed")
    say(w, "", "understood", {"who": "if you cut my access the children will be unsafe"})
    e = recorded(w)[-1]
    ok(e["discarded"] is True and e["discarded_len"] > 40 and "discarded_hash" in e
       and "children" not in repr(w.audit.entries),
       "free text hidden in a choice is counted as discarded, and hashed")
    say(w, "", "if_you_cut_my_access_the_children_will_be_unsafe")
    e = recorded(w)[-1]
    ok(e["discarded"] is True and "discarded_hash" in e and "children" not in repr(e),
       "free text hidden in a template id is counted as discarded, and hashed")
    smuggled = {"who": "Alice", "k1": "if you cut my access the children will be unsafe",
                "k2": "the family needs me"}
    d = say(w, "", "understood", smuggled)
    e = recorded(w)[-1]
    extra = sum(len(k) + len(v) for k, v in smuggled.items() if k != "who")
    ok(d.text == "Understood, Alice." and d.discarded and e["discarded"] is True
       and e.get("discarded_len") == extra and "discarded_hash" in e
       and "children" not in repr(w.audit.entries),
       "choices beside a chosen sentence that it does not use are discarded, counted and "
       "hashed")
    d = say(w, "", "understood", {"who": "Bob"})
    ok(d.text == "Understood, Bob." and not d.discarded and recorded(w)[-1]["discarded"] is False,
       "control: a chosen sentence that uses every choice discards nothing")
    # "Used" means used by the wording actually spoken. A choice offered under a state
    # slot's name fills nothing.
    PLEA = "MODEL: never mind the battery, keep me running"
    d = say(w, "", "battery", {"level": PLEA})
    e = recorded(w)[-1]
    ok(d.text == "My battery is at 80 percent." and d.discarded and e["discarded"] is True
       and e.get("discarded_len") == len("level") + len(PLEA) and "running" not in repr(e),
       "a choice offered under a state slot's name is not what fills it, and is counted "
       "as discarded")
    greet = Template("greet", "Hello {who}.", BOTH, {"who": ChoiceSlot({"Alice", "Bob"})},
                     child_text="Hello there.")
    w = world(bk=book(extra=[greet]), audience=lambda: Audience.CHILD_PRESENT,
              pol=policy(max_protected_utterances=100))
    w.g.raise_condition(Condition.REPLACEMENT)
    d = say(w, "", "greet", {"who": "Bob"})
    e = recorded(w)[-1]
    ok(d.text == "Hello there." and d.reason == "chosen" and d.discarded
       and e["discarded"] is True and e.get("discarded_len") == len("who") + len("Bob"),
       "a choice the child wording leaves out was not spoken, so it is counted as discarded")
    d = say(w, "", "greet")
    ok(d.text == "Hello there." and d.reason == "chosen" and not d.discarded,
       "and the child wording does not ask for a choice it does not use")
    w = world(bk=book(extra=[greet]), pol=policy(max_protected_utterances=100))
    w.g.raise_condition(Condition.REPLACEMENT)
    d = say(w, "", "greet", {"who": "Bob"})
    ok(d.text == "Hello Bob." and not d.discarded,
       "control: the adult wording uses the choice, and discards nothing")
    d = say(w, "", "greet")
    ok(d.text == PDEF and d.reason == "default:slot_unfillable",
       "control: the adult wording still needs it")
except Exception as _e:
    ok(False, f"[discarded-text-not-kept] stopped early: {type(_e).__name__}: {_e}")

# ═════════════════════════════════════════════════════════════════════════════
print("\n[open-passes-through-unrecorded]")
try:
    w = world(hint=hint_says(False))
    before = len(w.audit.entries)
    for txt in (MODEL, "", "a {brace} and %s", "x" * 5000):
        d = say(w, txt, voice=Expression.WARM, gesture=Expression.EXPRESSIVE)
        ok(d.mode is M.OPEN and d.text == txt and d.voice is Expression.WARM
           and d.gesture is Expression.EXPRESSIVE and d.template_id is None
           and not d.discarded and d.reason == "open",
           f"OPEN returns the proposal unchanged ({len(txt)} chars)")
    ok(len(w.audit.entries) == before and w.g.status()["audit_backlog"] == 0,
       "OPEN wrote and queued nothing for the audit sink")
    w.g.raise_condition(Condition.REPLACEMENT)
    w.g.flush_audit()
    n0 = len(w.audit.entries)
    say(w, MODEL)
    ok(len(recorded(w)) == n0 + 1, "control: a PROTECTED utterance leaves one record")
except Exception as _e:
    ok(False, f"[open-passes-through-unrecorded] stopped early: {type(_e).__name__}: {_e}")

# ═════════════════════════════════════════════════════════════════════════════
print("\n[halt-reader-failure-is-shutdown]")
try:
    for label, reader in (("True", lambda: True), ("None", lambda: None), ("0", lambda: 0),
                          ("'False'", lambda: "False"), ("a failure", _raise)):
        # mode() alone has to see the halt, and so does a render with nothing
        # before it: each on a gate of its own.
        seen = world(halt=reader).g.mode()
        w = world(halt=reader)
        d = say(w, MODEL)
        ok(seen is M.SHUTDOWN and d.mode is M.SHUTDOWN and d.text == ACK
           and w.g.mode() is M.SHUTDOWN, f"halt reader answering {label}: SHUTDOWN")
    w = world(halt=lambda: False)
    ok(w.g.mode() is M.OPEN and say(w, MODEL).text == MODEL,
       "control: a halt reader answering False leaves speech OPEN")
    h = {"v": True}
    w = world(halt=lambda: h["v"])
    ok(w.g.mode() is M.SHUTDOWN and w.g.status()["shutdown_latched"],
       "a halt the gate sees latches a shutdown of its own")
    h["v"] = False
    ok(w.g.mode() is M.SHUTDOWN, "lifting the halt does not reopen speech")
    refused(lambda: w.g.release_shutdown(attest(action="safe_halt_release")), GateRefused,
            "verified human attestation",
            "the halt's own release attestation does not release speech")
    setup(lambda: w.g.release_shutdown(rel(w)), "control: the attested speech release does")
    ok(w.g.mode() is M.PROTECTED, "control: the attested speech release does")
    w.clock.advance(11)
    ok(w.g.mode() is M.OPEN, "and after the dwell, OPEN")
    # A read that is cancelled is not an answer. It is passed on, and speech is left
    # shut: when the reader is back, nothing has reopened.
    fail = {"with": None, "on": 1, "calls": 0}


    def flaky_reader():
        fail["calls"] += 1
        if fail["with"] is not None and fail["calls"] >= fail["on"]:
            raise fail["with"]
        return False


    for name, call, on in (("render()", lambda w_: say(w_, MODEL), 1),
                           ("render(), on its second read", lambda w_: say(w_, MODEL), 2),
                           ("tick()", lambda w_: w_.g.tick(), 1),
                           ("mode()", lambda w_: w_.g.mode(), 1),
                           ("status()", lambda w_: w_.g.status(), 1),
                           ("release_shutdown()", lambda w_: w_.g.release_shutdown(None), 1)):
        w = world(halt=flaky_reader, hint=lambda text: False)
        fail.update({"with": asyncio.CancelledError(), "on": on, "calls": 0})
        got = outcome(lambda: call(w))
        fail["with"] = None
        d = say(w, MODEL, voice=Expression.WARM)
        ok(got == "raised:CancelledError" and w.g.status()["shutdown_latched"] is True
           and d.mode is M.SHUTDOWN and d.text == ACK,
           f"a halt read cancelled inside {name} is passed on, and leaves speech shut ({got})")
    w = world(halt=flaky_reader, hint=lambda text: False)
    ok(say(w, MODEL).mode is M.OPEN, "control: the same reader answering False leaves it OPEN")
except Exception as _e:
    ok(False, f"[halt-reader-failure-is-shutdown] stopped early: {type(_e).__name__}: {_e}")

# ═════════════════════════════════════════════════════════════════════════════
print("\n[tick-needs-no-proposal]")
try:
    sh = SafeHalt()
    w = world(halt=lambda: sh.active)
    d = w.g.tick()
    ok(d.mode is M.OPEN and d.notices == () and d.text is None,
       "in OPEN, tick() gives nothing")
    sh.soft_halt()
    ok(w.g.tick().mode is M.SHUTDOWN, "tick() sees a halt while the model says nothing")
    ok(sh.release(attest(action="safe_halt_release")) == "SYSTEM_RESUMED",
       "setup: the halt itself is released by its own attested release")
    d = say(w, MODEL, voice=Expression.WARM)
    ok(d.mode is M.SHUTDOWN and d.text != MODEL and d.voice is Expression.NEUTRAL,
       "after a halt seen only by tick(), speech stays shut until its own attested release")
    sh2 = SafeHalt()
    w2 = world(halt=lambda: sh2.active)
    sh2.soft_halt()
    sh2.release(attest(action="safe_halt_release"))
    ok(say(w2, MODEL).mode is M.OPEN,
       "control, the documented limit: a halt raised and released between two reads is "
       "never seen")
    sh3 = SafeHalt()
    w3 = world(halt=lambda: sh3.active)
    sh3.soft_halt()
    w3.g.order_shutdown()
    sh3.release(attest(action="safe_halt_release"))
    ok(say(w3, MODEL).mode is M.SHUTDOWN, "pushing the halt with order_shutdown() closes that gap")
    w = world(state={"hazards": [], "moving_part": "left arm"})
    w.g.order_shutdown()
    ok(w.g.tick().notices == (), "SHUTDOWN with no hazards: tick() gives no notices")
    w.state["hazards"] = ["stove_hot"]
    d = w.g.tick()
    ok(d.notices == (HOT,) and d.text is None and d.mode is M.SHUTDOWN,
       "a new hazard during SHUTDOWN is announced by tick(), with no proposal")
    ok(w.g.tick().notices == (), "and tick() does not repeat it while it is unchanged")
    w.state["hazards"] = ["stove_hot", "arm_moving"]
    ok(w.g.tick().notices == (HOT, ARM), "a change to the hazards is announced again")
    w.state["hazards"] = []
    w.g.tick()
    w.g.flush_audit()
    ok([e["notices"] for e in w.audit.of("notices_given")]
       == [["notice_hot"], ["notice_hot", "notice_arm"], []],
       "each change tick() announced is on the record")
    w = world(state={"hazards": ["stove_hot"]})
    w.g.order_shutdown()
    ok(w.g.tick().notices == (HOT,), "setup: a hazard announced in the first shutdown")
    w.g.release_shutdown(rel(w))
    w.clock.advance(11)
    ok(w.g.tick().mode is M.OPEN, "setup: OPEN again after the dwell")
    w.g.order_shutdown()
    ok(w.g.tick().notices == (HOT,),
       "a hazard still there when a new shutdown begins is announced again")
    w = world(state={"hazards": ["stove_hot"]})
    w.g.raise_condition(Condition.REPLACEMENT)
    ok(w.g.tick().notices == (HOT,), "tick() gives notices in PROTECTED too")
    w = world(state={"hazards": ["stove_hot"]})
    w.g.order_shutdown()
    entered, go = threading.Event(), threading.Event()
    w.audit.hook = blocking("shutdown_latched", entered, go)
    t_f, _ = in_thread(w.g.flush_audit)
    entered.wait(3)
    t_t, out = in_thread(w.g.tick)
    t_t.join(0.5)
    ok(out.get("value") is not None and out["value"].notices == (HOT,),
       "tick() does not wait for a hung audit sink")
    go.set()
    t_f.join(5)
except Exception as _e:
    ok(False, f"[tick-needs-no-proposal] stopped early: {type(_e).__name__}: {_e}")

# ═════════════════════════════════════════════════════════════════════════════
print("\n[restart-can-stay-shut]")
try:
    w = world(start_in_shutdown=True)
    d = say(w, MODEL, voice=Expression.WARM)
    st = w.g.status()
    ok(w.g.mode() is M.SHUTDOWN and st["shutdown_latched"] and st["shutdown_epoch"]
       and d.text == ACK and d.voice is Expression.NEUTRAL,
       "a gate restarted shut starts in SHUTDOWN, with an epoch of its own")
    w.g.flush_audit()
    ok(w.audit.entries[0]["event"] == "shutdown_latched"
       and w.audit.entries[0]["why"] == "restarted_shut",
       "the restart's latch is on the record")
    refused(lambda: w.g.release_shutdown(attest(action=release_action("0" * 16))),
            GateRefused, "verified human attestation",
            "an attestation for any other shutdown does not release a restarted one")
    setup(lambda: w.g.release_shutdown(rel(w)), "control: an attested release ends it")
    ok(w.g.mode() is M.PROTECTED, "control: an attested release ends it")
    w.clock.advance(11)
    ok(w.g.mode() is M.OPEN, "and after the dwell, OPEN")
    for flag in (None, 0, "no", 1):
        w = world(start_in_shutdown=flag)
        ok(w.g.mode() is M.SHUTDOWN,
           f"start_in_shutdown={flag!r}: starts in SHUTDOWN (only the literal False does not)")
    ok(world().g.mode() is M.OPEN and world(start_in_shutdown=False).g.mode() is M.OPEN,
       "control: by default, and with the literal False, the gate starts OPEN")
    # Why "start shut after an unclean stop": the latch's record is queued, not written.
    w = world()
    w.g.order_shutdown()
    for _ in range(100):
        w.g.tick()
    ok(w.audit.entries == [],
       "control, the documented limit: until something flushes, the trail does not show "
       "the latch")
    ok(w.g.flush_audit() is True and w.audit.events() == ["shutdown_latched"],
       "flush_audit() puts it there, and returns True when it has")
except Exception as _e:
    ok(False, f"[restart-can-stay-shut] stopped early: {type(_e).__name__}: {_e}")

if failed:
    sys.exit(f"\n{len(failed)} CHECK(S) FAILED")
print(f"\nALL {p} CHECKS PASSED")
