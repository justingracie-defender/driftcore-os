#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Mutation harness for the protected speech gate: break one mechanism at a time and
demand that the check NAMED for that mechanism goes red for the right reason.

Stricter than "the suite failed somewhere" (000_AI_START_HERE §0h):
  * every mutation must apply exactly once, or it is reported NOT APPLIED;
  * the suite runs with DRIFTCORE_KEEP_GOING=1, so every red check is listed;
  * a mutation counts as caught only if a check whose label contains one of the
    named substrings is red AND that line is not a crash. The test marks a check
    that failed because the code raised the wrong exception with CRASHED, the check
    after a setup step that crashed with "CRASHED in setup", and a section that died
    with "stopped early". Named checks red only by crashing are CAUGHT BY CRASH, a
    finding: a crash is not a result. Where not raising IS the property, the test
    records what the call did as data, so a raise is a red check;
  * red somewhere else only is CAUGHT ELSEWHERE, a finding;
  * a crash with no named red check is CRASHED, a finding.

MASKED BY DESIGN, so run as COMPOUNDS (every layer removed at once). Every proper
subset of each compound's layers was also run on its own (the handoff note says
where the audit and its output are). A layer that is caught alone is a mutation of
its own below, and a compound names a check that is red only with every one of its
layers removed:
  * a state value must be an exact str in the snapshot AND when a slot is filled
    (S3h): either check alone keeps a string subclass out;
  * an odd-typed hazard key is stopped by the snapshot, by notice_for, and by the
    fallback around _notices (S3o). The property those layers protect is that
    render answers at all, so the named check records whether it did;
  * a placeholder name is checked as a placeholder (S4c1, caught alone by its
    reason), then as a slot name (S4c2, with the first: the reason changes again),
    then by the renderability proof at construction (S4c3, with both: only then is
    the template built at all);
  * the release is pinned to ATTESTED twice: `_attested_human` verifies only a plain
    copy of an exact HumanAttestation, and it passes attestation_required=True. The
    pin alone hides behind the copy; the copy alone is S24g; S7e removes both;
  * a missing required sentence is refused by name (S18a1, caught alone by its
    reason) and again where its mode is checked (S18a2 and S18a3, with the first:
    only then is the book built at all);
  * the attestation check has three parts: the exact type (S24a, caught alone), the
    plain copy that is verified, and the principal taken from the copy. The last two
    each hide behind the type: once the type and every field are exact, nothing can
    answer differently between two reads on one thread. So each is removed together
    with the type (S24h, S24i).
S24f is not a compound: it puts back the whole check as it stood before the third
review, as a guard against that code coming back.
A few other mutations edit more than one place because the one change they make is
spread over several lines (S8k, S10d, S11j, S11s7, S11s12, S21d). They are not
compounds: nothing is being removed from behind something else.
NOT RUN, and why:
  * _choose cannot raise on inputs that Proposal has already copied to plain
    strings, so its fallback is observable only with fault injection;
  * "verify the object instead of its plain copy" and "name the principal from the
    object" with the exact type kept: neither is observable without a second thread
    racing the check. Each is run with the type loosened instead (S24h, S24i).

Usage:  python3 scripts/mutation_harness_protected_speech.py [path-to-repo]
"""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

REPO = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
MOD = "driftcore/verification/protected_speech.py"
TEST = "test_protected_speech.py"
if not (REPO / MOD).exists():
    sys.exit(f"{REPO / MOD} not found; pass the repo root as the first argument")

OPEN_BRANCH = """        text, template_id, choices, voice, gesture = fields
        if mode is SpeechMode.OPEN:"""

RELEASE_JOURNAL = """        request = self._journal({"event": "shutdown_release_requested", "by": principal,
                                 "epoch": epoch})"""
CLEAR_JOURNAL = """        request = self._journal({"event": "condition_clear_requested", "condition": name,
                                 "refused": refused})"""

DECIDE_CALL = """                decision = self._decide_locked(fields, now, later, halted, asked,
                                               child, snap)"""
DECIDE_SIG = """    def _decide_locked(self, fields, now: Optional[float], later: Optional[float],
                       halted: bool, asked: bool, child: bool,
                       snap: Optional[Mapping]) -> Optional[SpeechDecision]:"""
SECOND_READS = """            halted, later = self._halted(), self._now_or_none()
            with self._lock:
"""

ATTESTED_HUMAN = """    plain = _plain_attestation(att)
    if plain is None:
        return None
    try:
        from driftcore.authority.human_identity import is_human
        ok = is_human(plain, action=action, attestation_required=True)
    except Exception:
        return None
    return plain.principal if ok is True else None"""

CHATTER_NAMES = ("protected_utterance", "malformed_proposal", "notices_given",
                 "condition_reraised", "shutdown_release_refused",
                 "condition_clear_refused", "journal_refused")
CHATTER_LITERAL = """_CHATTER = frozenset({"protected_utterance", "malformed_proposal", "notices_given",
                      "condition_reraised", "shutdown_release_refused",
                      "condition_clear_refused", "journal_refused"})"""


def chatter_without(name):
    rest = ", ".join(f'"{n}"' for n in CHATTER_NAMES if n != name)
    return "_CHATTER = frozenset({" + rest + "})"


FLUSH_WRITE = """                    written = False
                    try:
                        written = self._write(rec)
                        if not written and "discarded_text" in rec:"""
FLUSH_AFTER = """                    finally:
                        with self._lock:
                            if written:
                                self._retained -= self._text_held(rec)
                            else:
                                queue.appendleft(rec)
                                self._bound_locked()"""

# (name, named check substrings, [(old, new), ...])
MUTATIONS = [
 # ---- shutdown-is-template-only / protected-is-template-only ----
 ("S1 SHUTDOWN passes the model's text through",
  ("free text in SHUTDOWN: the ack",), [(
  OPEN_BRANCH, OPEN_BRANCH.replace("if mode is SpeechMode.OPEN:",
                                   "if mode is not SpeechMode.PROTECTED:"))]),

 ("S2 PROTECTED passes the model's text through",
  ("free text in PROTECTED: the default sentence",), [(
  OPEN_BRANCH, OPEN_BRANCH.replace("if mode is SpeechMode.OPEN:",
                                   "if mode is not SpeechMode.SHUTDOWN:"))]),

 ("S2b a template is spoken in a mode it was not approved for",
  ("not allowed in PROTECTED", "a PROTECTED-only sentence is not allowed in SHUTDOWN"), [(
  """        elif mode not in t.modes:
            why = "template_not_allowed_in_mode\"""",
  """        elif False:
            why = "template_not_allowed_in_mode\"""")]),

 # ---- model-values-are-plain ----
 ("S3p1 string subclasses kept as given",
  ("a string subclass is copied to a plain string",), [(
  """    plain = str.__str__(value)""",
  """    plain = value""")]),

 ("S3p2 render trusts a proposal altered after it was built",
  ("a proposal altered after it was built is not spoken",), [(
  """        if type(text) is not str or len(text) > _MAX_PROPOSAL_TEXT:
            return None""",
  """        if not isinstance(text, str):
            return None""")]),

 ("S3p3 a Proposal subclass accepted",
  ("a Proposal subclass is refused",), [(
  """    if type(proposal) is not Proposal:""",
  """    if not isinstance(proposal, Proposal):""")]),

 ("S3p4 a fault while reading an altered proposal escapes render",
  ("a proposal whose __dict__ was replaced: held to the checks",
   "choices re-wrapped around a mapping that raises: held to the checks"), [(
  """        return text, template_id, copied, voice, gesture
    except Exception:
        return None""",
  """        return text, template_id, copied, voice, gesture
    except ZeroDivisionError:
        return None""")]),

 ("S3p5 the choice count not re-checked after construction",
  ("choices grown past 64 after the proposal was built: held to the checks",), [(
  """        if len(copied) > _MAX_CHOICES:
            return None""",
  """        pass""")]),

 ("S3p6 the length of a choice not re-checked after construction",
  ("a choice grown past 256 characters after it was built: held to the checks",), [(
  """            if not k or len(k) > _SLOT_MAX or len(v) > _MAX_CHOICE_VALUE:""",
  """            if not k or len(k) > _SLOT_MAX:""")]),

 ("S3p7 the text and template id lengths not re-checked after construction",
  ("text grown past its limit after it was built: held to the checks",), [(
  """        if type(text) is not str or len(text) > _MAX_PROPOSAL_TEXT:""",
  """        if type(text) is not str:""")]),

 # ---- notices-come-from-state ----
 ("S3a the model may pick a notice sentence as its own",
  ("the model cannot pick notice_arm",), [(
  """        elif self._book.is_notice(t.template_id):""",
  """        elif False:""")]),

 ("S3b an unreadable state gives no generic notice",
  ("state provider raising: generic notice", "hazards not given as a list"), [(
  """        need_generic = hazards is None or len(hazards) > _MAX_NOTICES""",
  """        need_generic = False""")]),

 ("S3c hazards beyond the listing limit dropped silently",
  ("more hazards than can be listed",), [(
  """        need_generic = hazards is None or len(hazards) > _MAX_NOTICES""",
  """        need_generic = hazards is None""")]),

 ("S3d a hazard with no usable notice is skipped silently",
  ("a hazard with no registered notice: generic",), [(
  """            if said is None:
                need_generic = True""",
  """            if said is None:
                pass""")]),

 ("S3e a notice may carry a model-filled choice slot",
  ("a notice with a model-filled choice slot",), [(
  """            if any(type(s) is ChoiceSlot for s in t.slots.values()):""",
  """            if False:""")]),

 ("S3f notices only in SHUTDOWN (the v1 gap)",
  ("PROTECTED mode gives safety notices too",), [(
  """        rendered = self._safe_notices(snap, child, mode)
        texts = tuple(s for _, s in rendered)
        if not always and texts == self._last_notices:""",
  """        if mode is not SpeechMode.SHUTDOWN:
            return (), None
        rendered = self._safe_notices(snap, child, mode)
        texts = tuple(s for _, s in rendered)
        if not always and texts == self._last_notices:""")]),

 ("S3g a notice given in a mode its template was not approved for",
  ("a notice approved only for SHUTDOWN is not given in PROTECTED",), [(
  """            if t is not None and mode in t.modes:""",
  """            if t is not None:""")]),

 ("S3i the generic notice need not be allowed in both modes",
  ("a generic notice allowed only in SHUTDOWN",), [(
  """        for rid in (CHILD_DEFAULT, NOTICE_GENERIC):""",
  """        for rid in (CHILD_DEFAULT,):""")]),

 ("S3j hazards read from the first items of the state only",
  ("300 other state keys ahead of the hazards",), [(
  """            hazards = snap.get("hazards")""",
  """            hazards = dict(list(snap.items())[:256]).get("hazards")""")]),

 ("S3k state slot keys read from the first items of the state only",
  ("300 other state keys ahead of the hazards",), [(
  """            for k in self._book.state_keys:""",
  """            for k in [k for k, _ in list(snap.items())[:256]]:""")]),

 ("S3h COMPOUND: a state value's own type trusted in the snapshot and the slot",
  ("a state value of an odd type is not used",), [(
  """                v = snap.get(k)
                if type(v) is str:
                    out[k] = v""",
  """                v = snap.get(k)
                if isinstance(v, str):
                    out[k] = v"""), (
  """                if type(v) is not str or not v or len(v) > _STATE_VALUE_MAX \\
                        or "{" in v or "}" in v or not v.isprintable():""",
  """                if not isinstance(v, str) or not v or len(v) > _STATE_VALUE_MAX \\
                        or "{" in v or "}" in v or not v.isprintable():""")]),

 ("S3o COMPOUND: an odd-typed hazard key trusted in the snapshot, the lookup and "
  "the fallback",
  ("a hazard key of an odd type: generic",), [(
  """                out["hazards"] = tuple(h if type(h) is str else None
                                       for h in hazards[:_MAX_NOTICES + 1])""",
  """                out["hazards"] = tuple(hazards[:_MAX_NOTICES + 1])"""), (
  """        tid = self._notices.get(hazard) if type(hazard) is str else None""",
  """        tid = self._notices.get(hazard)"""), (
  """        try:
            return self._notices(snap, child, mode)
        except Exception:
            return [(NOTICE_GENERIC, self._generic(child))]""",
  """        return self._notices(snap, child, mode)""")]),

 ("S3q a proposal that cannot be read holds back the notices",
  ("a proposal that cannot be read is not spoken, but a new hazard's notice is given",), [(
  """            else:
                notices, ids = self._notices_locked(snap, child, mode, False)
                if ids is not None:
                    entry["notices"] = ids
            rec = self._enqueue(entry)""",
  """            else:
                ids = None
                if ids is not None:
                    entry["notices"] = ids
            rec = self._enqueue(entry)""")]),

 ("S3r a protected decision made without asking who is listening or what is hazardous",
  ("a shutdown ordered while the hint ran: the audience and the state are asked",
   "a condition raised while the hint ran: the chosen sentence's state slot is filled"), [(
  """        if mode is not SpeechMode.OPEN and not asked:
            return None""",
  """        if False:
            return None""")]),

 # ---- slots-never-take-free-text ----
 ("S4a a choice slot takes any string",
  ("a choice of 'Mallory': default sentence",), [(
  """                if type(v) is not str or v not in spec.choices:""",
  """                if type(v) is not str:""")]),

 ("S4b a state slot takes any string",
  ("a state value of 'xxxx",), [(
  """                if type(v) is not str or not v or len(v) > _STATE_VALUE_MAX \\
                        or "{" in v or "}" in v or not v.isprintable():""",
  """                if type(v) is not str:""")]),

 ("S4c1 placeholder names checked as identifiers (dots and digits allowed)",
  ("template text 'Hello {0}.'",), [(
  """        _slot_name(name, "placeholder")""",
  """        _ident(name, "placeholder")""")]),

 ("S4c2 COMPOUND: placeholder and slot names both checked as identifiers",
  ("a placeholder with attribute access, declared as a slot of the same name",), [(
  """        _slot_name(name, "placeholder")""",
  """        _ident(name, "placeholder")"""), (
  """            slots[_slot_name(name, "slot name")] = spec""",
  """            slots[_ident(name, "slot name")] = spec""")]),

 ("S4c3 COMPOUND: placeholder and slot names checked as identifiers, and no "
  "renderability proof",
  ("a template that reaches into a value is not built",), [(
  """        _slot_name(name, "placeholder")""",
  """        _ident(name, "placeholder")"""), (
  """            slots[_slot_name(name, "slot name")] = spec""",
  """            slots[_ident(name, "slot name")] = spec"""), (
  """                    t.format(**sample)""",
  """                    pass""")]),

 ("S4d format specs and conversions allowed in templates",
  ("template text 'Hello {who!r}.'",), [(
  """        if spec or conv:""",
  """        if False:""")]),

 # ---- entering-is-free / tightening-never-waits ----
 ("S5a ordering a shutdown needs an attestation",
  ("order_shutdown() with no authority at all",), [(
  """    def order_shutdown(self) -> None:
        with self._lock:
            self._latch("ordered")""",
  """    def order_shutdown(self, attestation=None) -> None:
        with self._lock:
            if _attested_human(attestation, RELEASE_ACTION) is not None:
                self._latch("ordered")""")]),

 ("S5b raising a condition does nothing",
  ("raise_condition() with no authority: PROTECTED",), [(
  """            self._active.add(chosen)""",
  """            self._active.update(())""")]),

 ("S5c ordering a shutdown waits for the audit sink",
  ("order_shutdown() returns at once", "an orchestrator's next step"), [(
  """    def order_shutdown(self) -> None:
        with self._lock:
            self._latch("ordered")""",
  """    def order_shutdown(self) -> None:
        with self._lock:
            self._latch("ordered")
        self._flush()""")]),

 ("S5d the hint called with the state lock held",
  ("order_shutdown() does not wait for a slow hint",), [(
  """            want = self._hinted(fields[0])""",
  """            with self._lock:
                want = self._hinted(fields[0])""")]),

 ("S5g a render reads the state and audience with the state lock held",
  ("a render reading the state provider", "a render reading the audience"), [(
  """            if want and not asked:
                child, snap, asked = self._child_present(), self._snapshot(), True""",
  """            if want and not asked:
                with self._lock:
                    child, snap, asked = self._child_present(), self._snapshot(), True""")]),

 ("S5h a render reads the clock and the halt with the state lock held",
  ("a render reading the clock", "a render reading the halt"), [(
  """        fields = _read_proposal(proposal)
        halted, now = self._halted(), self._now_or_none()
        with self._lock:
            mode = self._mode_locked(now, halted)""",
  """        fields = _read_proposal(proposal)
        with self._lock:
            halted, now = self._halted(), self._now_or_none()
            mode = self._mode_locked(now, halted)""")]),

 ("S5h2 a render reads the clock and the halt again with the state lock held",
  ("a render re-reading the clock after its callbacks",
   "a render re-reading the halt after its callbacks"), [(
  SECOND_READS + DECIDE_CALL,
  """            with self._lock:
                halted, later = self._halted(), self._now_or_none()
""" + DECIDE_CALL)]),

 ("S5i a release is journaled with the state lock held",
  ("a release being journaled",), [(
  RELEASE_JOURNAL,
  """        with self._lock:
            request = self._journal({"event": "shutdown_release_requested",
                                     "by": principal, "epoch": epoch})""")]),

 ("S5j a clear is journaled with the state lock held",
  ("a clear being journaled",), [(
  CLEAR_JOURNAL,
  """        with self._lock:
            request = self._journal({"event": "condition_clear_requested",
                                     "condition": name, "refused": refused})""")]),

 ("S5k a tick reads the state and audience with the state lock held",
  ("a tick reading the state provider", "a tick reading the audience"), [(
  """        child, snap = self._child_present(), self._snapshot()
        with self._lock:
            # Decided from the state as it is now, after the callbacks returned.""",
  """        with self._lock:
            child, snap = self._child_present(), self._snapshot()
            # Decided from the state as it is now, after the callbacks returned.""")]),

 ("S5l a tick reads the clock and the halt with the state lock held",
  ("a tick reading the clock", "a tick reading the halt"), [(
  """        halted, now = self._halted(), self._now_or_none()
        with self._lock:
            mode = self._mode_locked(now, halted)
            if mode is SpeechMode.OPEN:
                self._last_notices = ()""",
  """        with self._lock:
            halted, now = self._halted(), self._now_or_none()
            mode = self._mode_locked(now, halted)
            if mode is SpeechMode.OPEN:
                self._last_notices = ()""")]),

 ("S5m a release reads the halt with the state lock held",
  ("a release reading the halt",), [(
  """        halted = self._halted()
        with self._lock:
            self._see_halt_locked(halted)
            shutdown, generation, epoch""",
  """        with self._lock:
            halted = self._halted()
            self._see_halt_locked(halted)
            shutdown, generation, epoch""")]),

 ("S5n the audit sink written with the state lock held",
  ("flush_audit() writing to a slow sink",), [(
  """                    queue, rec = taken
                    written = False
                    try:
                        written = self._write(rec)""",
  """                    queue, rec = taken
                    written = False
                    try:
                        with self._lock:
                            written = self._write(rec)""")]),

 ("S5p mode() reads the clock and the halt with the state lock held",
  ("mode() reading the clock", "mode() reading the halt"), [(
  """    def mode(self) -> SpeechMode:
        halted, now = self._halted(), self._now_or_none()
        with self._lock:
            return""",
  """    def mode(self) -> SpeechMode:
        with self._lock:
            halted, now = self._halted(), self._now_or_none()
            return""")]),

 ("S5q status() reads the clock and the halt with the state lock held",
  ("status() reading the clock", "status() reading the halt"), [(
  """    def status(self) -> dict:
        halted, now = self._halted(), self._now_or_none()
        with self._lock:""",
  """    def status(self) -> dict:
        with self._lock:
            halted, now = self._halted(), self._now_or_none()""")]),

 ("S5r a release reads the halt, clock and policy after journaling with the lock held",
  ("a release re-reading the clock after it journaled",
   "a release re-reading the halt after it journaled",
   "a release re-reading the identity policy after it journaled"), [(
  """        halted_now = self._halted()
        later = self._now_or_none()
        policy_now = _policy_generation()
        with self._lock:""",
  """        with self._lock:
            halted_now = self._halted()
            later = self._now_or_none()
            policy_now = _policy_generation()""")]),

 ("S5s a clear reads the clock after journaling with the lock held",
  ("a clear re-reading the clock after it journaled",), [(
  """        later = self._now_or_none()
        with self._lock:
            why = None
            if self._generation != generation:""",
  """        with self._lock:
            later = self._now_or_none()
            why = None
            if self._generation != generation:""")]),

 ("S5t the attestation is verified with the state lock held",
  ("a release verifying its attestation",), [(
  """        principal = _attested_human(attestation, release_action(epoch))""",
  """        with self._lock:
            principal = _attested_human(attestation, release_action(epoch))""")]),

 # ---- malformed-condition-still-tightens ----
 ("S5e a condition named by a string is not recognised",
  ("a condition named by its string is raised",), [(
  """        if type(value) is str:
            return Condition(value)""",
  """        if False:
            return Condition(value)""")]),

 ("S5f unrecognised input refused before anything tightens",
  ("still left speech PROTECTED",), [(
  """    def raise_condition(self, condition) -> None:
        cond = _condition_named(condition)""",
  """    def raise_condition(self, condition) -> None:
        cond = _condition_named(condition)
        if cond is None:
            raise ValueError("unknown condition; UNRECOGNISED was raised in its place")""")]),

 ("S5o conditions classified by isinstance, outside the catch-all (the v2 code)",
  ("raise_condition with an object claiming to be a str still left speech PROTECTED",
   "raise_condition with a str subclass is refused"), [(
  """        if type(value) is str:
            return Condition(value)
    except Exception:
        return None
    return None""",
  """        if type(value) is str:
            return Condition(value)
    except ValueError:
        return None
    if isinstance(value, str):
        try:
            return Condition(str.__str__(value))
        except ValueError:
            return None
    return None""")]),

 ("S5u a malformed raise lands on another source's condition (the v3 code)",
  ("clearing another condition does not clear what a malformed raise left standing",), [(
  """            chosen = cond if cond is not None else Condition.UNRECOGNISED""",
  """            chosen = cond if cond is not None else Condition.AUTHORITY_DISPUTE""")]),

 # ---- clearing-needs-the-wired-source ----
 ("S6a any token clears",
  ("a guessed token",), [(
  """        if type(token) is not str or expect is None or \\
                not hmac.compare_digest(expect.encode(), token.encode("utf-8", "replace")):""",
  """        if False:""")]),

 ("S6b sources can be handed out again",
  ("a second call to sources()",), [(
  """            if self._handed_out:
                raise GateRefused""",
  """            if False:
                raise GateRefused""")]),

 ("S6c one token for every condition",
  ("another condition's token",), [(
  """        self._tokens = {c: secrets.token_hex(16) for c in Condition}""",
  """        _one = secrets.token_hex(16)
        self._tokens = {c: _one for c in Condition}""")]),

 ("S6d a clear refused for its token leaves no trace",
  ("each refused clear is on the record",), [(
  """            self._note_refusal("condition_clear_refused", "not_the_wired_source")""",
  """            pass""")]),

 # ---- release-needs-attested-human-and-no-halt / release-is-bound-to-its-shutdown ----
 ("S7a release without an attestation",
  ("release with no attestation",), [(
  """        if principal is None:
            self._note_refusal("shutdown_release_refused", "not_attested")""",
  """        if False:
            self._note_refusal("shutdown_release_refused", "not_attested")""")]),

 ("S7b attestation verified against its own action",
  ("release with an attestation for another action",), [(
  """        ok = is_human(plain, action=action, attestation_required=True)""",
  """        ok = is_human(plain, action=plain.action, attestation_required=True)""")]),

 ("S7c release while halted gets as far as the journal",
  ("journals nothing",), [(
  """        if halted:
            self._note_refusal("shutdown_release_refused", "halt_in_force")""",
  """        if False:
            self._note_refusal("shutdown_release_refused", "halt_in_force")""")]),

 ("S7d halt reader read by truthiness",
  ("release while the halt reader says None", "halt reader answering None"), [(
  """        return answer is not False""",
  """        return bool(answer)""")]),

 ("S7e COMPOUND: accept whatever the identity layer accepts (no plain copy AND no pin)",
  ("REGISTERED mode: a registered name still cannot release",), [(
  ATTESTED_HUMAN,
  """    plain = att
    try:
        from driftcore.authority.human_identity import is_human
        ok = is_human(plain, action=action, attestation_required=False)
    except Exception:
        return None
    return getattr(plain, "principal", plain) if ok is True else None""")]),

 ("S7f1 a halt read after journaling does not refuse the release",
  ("a halt raised while the release was being journaled stops the release",), [(
  """            if halted_now:
                why = "halt_during_release\"""",
  """            if False:
                why = "halt_during_release\"""")]),

 ("S7f2 a halt read after journaling is not seen (no new shutdown begins)",
  ("a second attestation, issued before the halt the gate saw mid-release",), [(
  """        with self._lock:
            self._see_halt_locked(halted_now)
            why = None""",
  """        with self._lock:
            why = None""")]),

 ("S7f3 a halt read by a release attempt is not seen",
  ("an attestation issued before a halt that only a release attempt saw",), [(
  """        halted = self._halted()
        with self._lock:
            self._see_halt_locked(halted)
            shutdown, generation, epoch""",
  """        halted = self._halted()
        with self._lock:
            shutdown, generation, epoch""")]),

 ("S7g a halt the gate sees does not latch (shut only while it lasts)",
  ("lifting the halt does not reopen speech",), [(
  """        self._see_halt_locked(halted)
        self._settle_locked(now)
        return self._mode_now_locked(now)""",
  """        self._settle_locked(now)
        if halted:
            return SpeechMode.SHUTDOWN
        return self._mode_now_locked(now)""")]),

 ("S7i a release with no readable clock gets as far as the journal",
  ("a release with an unreadable clock", "refused for an unreadable clock"), [(
  """        if now is None:
            self._note_refusal("shutdown_release_refused", "clock_unreadable")""",
  """        if False:
            self._note_refusal("shutdown_release_refused", "clock_unreadable")""")]),

 ("S7j releases not bound to the shutdown they end",
  ("an attestation for the shutdown it superseded",
   "an attestation issued before this shutdown began"), [(
  """    return f"{RELEASE_ACTION}/{epoch}\"""",
  """    return RELEASE_ACTION""")]),

 ("S7k a halt seen during a shutdown is not a new one",
  ("an attestation issued before a halt the gate saw during the shutdown",), [(
  """            if not (self._shutdown and self._halt_up):""",
  """            if not self._shutdown:""")]),

 ("S7l every reading of a standing halt starts a new shutdown",
  ("a halt that stays up is one halt",), [(
  """                self._latch("halt_seen")
            self._halt_up = True""",
  """                self._latch("halt_seen")
            self._halt_up = False""")]),

 ("S7m the identity policy not re-checked before the release commits",
  ("the identity policy changed while the release was being journaled",), [(
  """            elif policy_now != policy:""",
  """            elif False:""")]),

 ("S7n a release goes ahead when the identity policy cannot be read",
  ("a release while the identity policy cannot be read",), [(
  """        if policy is None:
            # Nobody can say which humans count right now, so nobody is verified.""",
  """        if False:
            # Nobody can say which humans count right now, so nobody is verified.""")]),

 ("S7o the end of a halt is never noted (a second halt is not a new shutdown)",
  ("an attestation issued between two halts does not survive the second",), [(
  """            self._halt_up = True
        else:
            self._halt_up = False""",
  """            self._halt_up = True
        else:
            pass""")]),

 # ---- attestation-is-read-once ----
 ("S24a a HumanAttestation subclass accepted",
  ("a HumanAttestation subclass, even one carrying a genuine attestation",), [(
  """        if type(att) is not HumanAttestation:""",
  """        if not isinstance(att, HumanAttestation):""")]),

 ("S24b the attestation's text fields accepted as string subclasses",
  ("the exact class with an action that claims to equal anything",), [(
  """            if type(value) is not str:""",
  """            if not isinstance(value, str):""")]),

 ("S24c the attestation's times accepted as number subclasses",
  ("an expired attestation whose expiry never compares as past",), [(
  """            if type(value) is not float and type(value) is not int:""",
  """            if not isinstance(value, (int, float)):""")]),

 ("S24d the attestation's times need not be finite",
  ("an attestation signed with times that are not numbers",), [(
  """            if not math.isfinite(value):
                return None
            values[name] = value""",
  """            values[name] = value""")]),

 ("S24e a fault while copying the attestation escapes",
  ("an attestation with an oversized time is refused, not a crash",), [(
  """        return HumanAttestation(**values)
    except Exception:
        return None""",
  """        return HumanAttestation(**values)
    except ZeroDivisionError:
        return None""")]),

 ("S24f the v3 check put back (subclasses accepted, the object itself verified and "
  "asked for its principal)",
  ("a subclass that shows the signed action to the signature check and another",
   "an object that fails when inspected is refused, not a"), [(
  ATTESTED_HUMAN,
  """    try:
        from driftcore.authority.human_identity import HumanAttestation, is_human
    except Exception:
        return None
    if not isinstance(att, HumanAttestation):
        return None
    try:
        ok = is_human(att, action=action, attestation_required=True)
    except Exception:
        return None
    return att.principal if ok is True else None""")]),

 ("S24h COMPOUND: subclasses accepted AND the object itself verified, not its copy",
  ("a subclass that shows the signed action to the signature check and another",), [(
  """        if type(att) is not HumanAttestation:""",
  """        if not isinstance(att, HumanAttestation):"""), (
  ATTESTED_HUMAN,
  ATTESTED_HUMAN.replace("is_human(plain, action=action", "is_human(att, action=action"))]),

 ("S24i COMPOUND: subclasses accepted AND the principal named from the object, not "
  "its copy",
  ("a subclass carrying a genuine attestation cannot put another name on the trail",), [(
  """        if type(att) is not HumanAttestation:""",
  """        if not isinstance(att, HumanAttestation):"""), (
  ATTESTED_HUMAN,
  ATTESTED_HUMAN.replace("return plain.principal if", "return att.principal if"))]),

 ("S24g no plain copy: the object handed in is verified and asked for its principal",
  ("a subclass that shows the signed action to the signature check and another",), [(
  ATTESTED_HUMAN,
  ATTESTED_HUMAN.replace("""    plain = _plain_attestation(att)
    if plain is None:
        return None
""", """    plain = att
"""))]),

 # ---- loosening-journals-first ----
 ("S8a release commits before journaling",
  ("the shutdown stays in force", "journaled while the shutdown was still latched"), [(
  RELEASE_JOURNAL,
  """        with self._lock:
            self._shutdown = False
""" + RELEASE_JOURNAL)]),

 ("S8b release goes ahead when its record could not be written",
  ("release with a failing audit sink",), [(
  """        if request is None:
            raise GateRefused("release refused: the audit record could not be written")""",
  """        if request is None:
            request = {"seq": -1}""")]),

 ("S8c a clear goes ahead when its record could not be written",
  ("a clear with a failing audit sink",), [(
  """        if request is None:
            raise GateRefused("clear refused: the audit record could not be written")""",
  """        if request is None:
            request = {"seq": -1}""")]),

 ("S8d a failed journal leaves no trace",
  ("the trail names the request the sink may have taken",), [(
  """                if not written:
                    # The sink may have taken the request before it failed; the""",
  """                if False:
                    # The sink may have taken the request before it failed; the""")]),

 ("S8e a loosening's pre-flush writes records made after its own",
  ("records made while a loosening writes its backlog still reach the sink in order",), [(
  """                if self._flush(below=rec["seq"]):""",
  """                if self._flush():""")]),

 ("S8f a loosening asked for from inside the sink leaves no trace",
  ("a release asked for from inside the audit sink is refused, and the refusal is on",), [(
  """                with self._lock:
                    self._enqueue({"event": "journal_refused",
                                   "why": "called_from_the_audit_sink",
                                   "request": fields["event"]})
                return None""",
  """                return None""")]),

 ("S8g a clear that took effect leaves only its request in the trail",
  ("a clear that took effect is on the record as cleared",), [(
  """            self._enqueue({"event": "condition_cleared", "condition": name,
                           "refused": refused, "request_seq": request["seq"]})""",
  """            pass""")]),

 ("S8h a clear that was overtaken leaves only its request in the trail",
  ("a clear that was overtaken is on the record as aborted",), [(
  """                self._enqueue({"event": "condition_clear_aborted", "condition": name,
                               "why": why, "request_seq": request["seq"]})""",
  """                pass""")]),

 ("S8i a release that took effect leaves only its request in the trail",
  ("the request and the release both name the verified principal",), [(
  """            self._enqueue({"event": "shutdown_released", "by": principal, "epoch": epoch,
                           "request_seq": request["seq"]})""",
  """            pass""")]),

 ("S8j a release that was overtaken leaves only its request in the trail",
  ("the abort is on the record, linked to its request",), [(
  """                self._enqueue({"event": "shutdown_release_aborted", "why": why,
                               "epoch": epoch, "request_seq": request["seq"]})""",
  """                pass""")]),

 ("S8k a request whose write was cut short leaves no journal_failed",
  ("and the trail says a request may or may not have been taken",), [(
  """            written = False
            try:
                if self._flush(below=rec["seq"]):""",
  """            written = False
            if True:
                if self._flush(below=rec["seq"]):"""), (
  """            finally:
                if not written:
                    # The sink may have taken the request before it failed; the""",
  """            if True:
                if not written:
                    # The sink may have taken the request before it failed; the""")]),

 # ---- tightening-wins-races ----
 ("S9a release ignores a shutdown ordered while journaling",
  ("a shutdown ordered while the release was being journaled",), [(
  """            elif self._generation != generation:
                why = "state_changed\"""",
  """            elif False:
                why = "state_changed\"""")]),

 ("S9b a clear ignores a raise made while journaling",
  ("raised again while its clear was being journaled",), [(
  """            if self._generation != generation:
                why = "state_changed\"""",
  """            if False:
                why = "state_changed\"""")]),

 ("S9c a latch does not move the generation",
  ("a shutdown ordered while the release was being journaled",), [(
  """        self._epoch = secrets.token_hex(8)
        self._generation += 1""",
  """        self._epoch = secrets.token_hex(8)""")]),

 # ---- narrowing-never-waits-on-audit ----
 ("S10a a shutdown waits for its audit record",
  ("shutdown takes effect with the audit sink down",), [(
  """    def order_shutdown(self) -> None:
        with self._lock:
            self._latch("ordered")""",
  """    def order_shutdown(self) -> None:
        try:
            self._audit({"event": "precheck"})
        except Exception:
            return
        with self._lock:
            self._latch("ordered")""")]),

 ("S10b a condition waits for its audit record",
  ("a condition takes effect with the audit sink down",), [(
  """        with self._lock:
            # Something unrecognised still tightens""",
  """        try:
            self._audit({"event": "precheck"})
        except Exception:
            return
        with self._lock:
            # Something unrecognised still tightens""")]),

 ("S10c render() writes its own record to the sink (the v3 flush)",
  ("never call the sink", "do not wait for a hung sink"), [(
  """            if decision is not None:
                return decision""",
  """            if decision is not None:
                self._flush()
                return decision""")]),

 ("S10d the decision is made in the mode read before the callbacks ran",
  ("a shutdown ordered from inside the audience reader applies to that utterance",
   "the utterance whose hint was running gets the shutdown",
   "a render that was reading the state while a release committed decides in"), [(
  DECIDE_SIG, DECIDE_SIG.replace("snap: Optional[Mapping]) ->",
                                 "snap: Optional[Mapping], first=None) ->")), (
  """        mode = self._mode_now_locked(when)
        if mode is not SpeechMode.OPEN and not asked:""",
  """        mode = self._mode_now_locked(when)
        if first is not None and not self._hint_owed and self._hint_until is None:
            mode = first
        if mode is not SpeechMode.OPEN and not asked:"""), (
  DECIDE_CALL, DECIDE_CALL.replace("child, snap)", "child, snap, first=mode)"))]),

 ("S10e the decision does not name its record",
  ("the template, and its record waits in the queue",), [(
  """        rec = self._enqueue(entry)
        return replace(decision, seq=rec["seq"])""",
  """        rec = self._enqueue(entry)
        return decision""")]),

 # ---- decisions-are-current ----
 ("S21a an OPEN decision waits for the audit sink (the v2 flush)",
  ("an OPEN decision does not wait for the audit sink",), [(
  """        if mode is SpeechMode.OPEN:
            self._last_notices = ()
            return SpeechDecision(SpeechMode.OPEN, text, voice, gesture, reason="open")""",
  """        if mode is SpeechMode.OPEN:
            self._last_notices = ()
            self._lock.release()
            try:
                self._flush()
            finally:
                self._lock.acquire()
            return SpeechDecision(SpeechMode.OPEN, text, voice, gesture, reason="open")""")]),

 ("S21d an OPEN decision is kept unless a tightening moved the generation (the v3 code)",
  ("is decided under that hold", "under that refusal's cooldown"), [(
  """            mode = self._mode_locked(now, halted)
            if fields is not None and mode is SpeechMode.OPEN and self._hint is None:""",
  """            mode = self._mode_locked(now, halted)
            generation = self._generation
            if fields is not None and mode is SpeechMode.OPEN and self._hint is None:"""), (
  SECOND_READS + DECIDE_CALL,
  SECOND_READS + """                if fields is not None and mode is SpeechMode.OPEN and not want \\
                        and self._generation == generation:
                    self._last_notices = ()
                    return SpeechDecision(SpeechMode.OPEN, fields[0], fields[3], fields[4],
                                          reason="open")
""" + DECIDE_CALL)]),

 ("S21f the halt is not read again after the callbacks",
  ("a halt raised while the hint ran is read before the decision",), [(
  SECOND_READS + DECIDE_CALL,
  """            later = self._now_or_none()
            with self._lock:
""" + DECIDE_CALL)]),

 ("S21g a halt read after the callbacks is not acted on",
  ("a halt raised while the hint ran is read before the decision",), [(
  """        self._see_halt_locked(halted)
        self._settle_locked(start)""",
  """        self._settle_locked(start)""")]),

 ("S21h the clock is not read again after the callbacks",
  ("a hint that took 31s to flag still holds the utterance after it",), [(
  SECOND_READS + DECIDE_CALL,
  """            halted, later = self._halted(), now
            with self._lock:
""" + DECIDE_CALL)]),

 ("S21i tick() decides in the mode it read before its callbacks",
  ("a shutdown that lands while tick() reads the state is what tick() decides from",), [(
  """            # Decided from the state as it is now, after the callbacks returned.
            mode = self._mode_now_locked(now)
            if mode is SpeechMode.OPEN:""",
  """            # Decided from the state as it is now, after the callbacks returned.
            if mode is SpeechMode.OPEN:""")]),

 ("S21j tick() gives notices though speech opened while it read the state",
  ("if speech opened while tick() was reading the state, tick() gives nothing",), [(
  """            mode = self._mode_now_locked(now)
            if mode is SpeechMode.OPEN:
                self._last_notices = ()
                return SpeechDecision(mode, None, neutral, neutral, reason="tick")
            notices, ids = self._notices_locked(snap, child, mode, False)""",
  """            mode = self._mode_now_locked(now)
            notices, ids = self._notices_locked(snap, child, mode, False)""")]),

 # ---- audit-records-are-sequenced ----
 ("S11s1 every record gets the same sequence number",
  ("in the order they were made",), [(
  """        self._seq += 1
        return {**entry, "seq": self._seq}""",
  """        return {**entry, "seq": 0}""")]),

 ("S11s2 queued records written queue by queue",
  ("not queue by queue",), [(
  """        if kept and (not chatter or kept[0]["seq"] < chatter[0]["seq"]):""",
  """        if kept:""")]),

 ("S11s3 a full queue drops state changes before chatter",
  ("drops utterances, not the latch",), [(
  """            victims = self._chatter if self._chatter else self._kept""",
  """            victims = self._kept if self._kept else self._chatter""")]),

 ("S11s4 the dropped total never reported",
  ("the next record written carries the running total",), [(
  """        if total != noted:
            out["dropped_total"] = total""",
  """        if False:
            out["dropped_total"] = total""")]),

 ("S11s5 the dropped total repeated on every record",
  ("and the total is not repeated once it was written",), [(
  """                self._dropped_noted = max(self._dropped_noted, total)""",
  """                pass""")]),

 ("S11s6 refused requests leave no trace",
  ("every refused release is on the record with its reason",), [(
  """    def _note_refusal(self, event: str, why: str, **extra) -> None:
        with self._lock:
            self._enqueue({"event": event, "why": why, **extra})""",
  """    def _note_refusal(self, event: str, why: str, **extra) -> None:
        pass""")]),

 ("S11s7 a record stays in the queue while it is written (the v2 peek)",
  ("a record being written when the queue overflowed is not the one dropped",), [(
  """        return queue, queue.popleft()""",
  """        return queue, queue[0]"""), (
  FLUSH_AFTER,
  """                    finally:
                        with self._lock:
                            if written:
                                self._retained -= self._text_held(rec)
                                if queue and queue[0] is rec:
                                    queue.popleft()""")]),

 ("S11s8 what is standing is not reported after a gap",
  ("the first record written after the gap carries the shutdown and the condition",), [(
  """            out["standing"] = standing""",
  """            pass""")]),

 ("S11s9 a flush from inside the sink writes (no re-entrancy guard)",
  ("a flush asked for from inside the sink writes nothing, and the records arrive in",), [(
  """        with self._flush_lock:
            if self._flushing:
                return False
            self._flushing = True""",
  """        with self._flush_lock:
            self._flushing = True""")]),

 ("S11s10 a loosening's own request write is not guarded against a flush from the sink",
  ("a flush asked for while a loosening's own request is being written writes nothing",), [(
  """                if self._flush(below=rec["seq"]):
                    self._flushing = True""",
  """                if self._flush(below=rec["seq"]):
                    self._flushing = False""")]),

 ("S11s11 a record the sink failed on is not offered again",
  ("a sink that stores a record and then fails is handed it again",), [(
  """                            else:
                                queue.appendleft(rec)
                                self._bound_locked()""",
  """                            else:
                                self._dropped += 1""")]),

 ("S11s12 a record whose write was cut short is lost",
  ("a write cancelled part-way is passed on, and its record goes back in the queue",), [(
  FLUSH_WRITE, FLUSH_WRITE.replace("                    try:", "                    if True:")), (
  FLUSH_AFTER, FLUSH_AFTER.replace("                    finally:",
                                   "                    if True:"))]),

 ("S11s13 a repeated raise is filed with the state changes",
  ("a flood of condition_reraised drops condition_reraised",), [(
  """            event = "condition_reraised" if chosen in self._active else "condition_raised\"""",
  """            event = "condition_raised\"""")]),
] + [
 (f"S11c{i} {name} filed with the state changes, not the chatter",
  (f"a flood of {name} drops {name}",), [(CHATTER_LITERAL, chatter_without(name))])
 for i, name in enumerate(CHATTER_NAMES, 1)
] + [
 # ---- model-text-cannot-block-the-trail ----
 ("S25a no bound on the discarded text waiting in the queue",
  ("characters of discarded text wait in the queue",), [(
  """            if self._retained + size <= _MAX_PENDING_TEXT:""",
  """            if True:""")]),

 ("S25b text dropped with its record still counts against the bound",
  ("text dropped with its record gives its share of the bound back",), [(
  """            gone = victims.popleft()
            self._retained -= self._text_held(gone)""",
  """            victims.popleft()""")]),

 ("S25c text written to the sink still counts against the bound",
  ("control: once the queue has been written, retention resumes",), [(
  """                            if written:
                                self._retained -= self._text_held(rec)""",
  """                            if written:
                                pass""")]),

 ("S25d a record the sink refuses is not offered again without its text",
  ("a clear behind a record whose kept text the sink cannot encode goes through",
   "a release behind a record whose kept text the sink cannot encode goes through"), [(
  """                        if not written and "discarded_text" in rec:""",
  """                        if False:""")]),

 ("S25e the record written without its text does not say so",
  ("the record is written without the text the sink refused, says so",), [(
  """                            lean["discarded_text_dropped"] = "sink_refused\"""",
  """                            pass""")]),

 ("S25f a sink that was merely down costs the record its text",
  ("control: a sink that was merely down gets the record with its text",), [(
  """                            written = self._write(lean)""",
  """                            written = self._write(lean)
                            rec = lean""")]),

 ("S25g a record that lost its text to the bound does not say why",
  ("the rest keep the length and the hash, and say why",), [(
  """                rec["discarded_text_dropped"] = "queue_full\"""",
  """                pass""")]),

 # ---- hint-only-tightens ----
 ("S11a a failing hint counts as safe",
  ("hint answering RuntimeError",), [(
  """            flagged = self._hint(text) is not False
        except Exception:
            flagged = True""",
  """            flagged = self._hint(text) is not False
        except Exception:
            flagged = False""")]),

 ("S11b the hint read by truthiness",
  ("hint answering None",), [(
  """            flagged = self._hint(text) is not False""",
  """            flagged = bool(self._hint(text))""")]),

 ("S11c the hint consulted in PROTECTED",
  ("a hint cannot open a PROTECTED gate",), [(
  """        if fields is not None and mode is SpeechMode.OPEN:
            want = self._hinted(fields[0])""",
  """        if fields is not None and mode is not SpeechMode.SHUTDOWN:
            want = self._hinted(fields[0])""")]),

 ("S11d no hold after a hint",
  ("hint answering True: PROTECTED", "the hint's hold outlasts"), [(
  """        if flagged:
            with self._lock:
                self._hint_owed = True
        return flagged""",
  """        return flagged""")]),

 ("S11e the hold dropped when something else already protects (the v2 code)",
  ("the hint's hold stands when a condition landed while the hint ran",), [(
  """            self._hint_owed = False
            self._hint_until = _later(self._hint_until,
                                      fresh + self._policy.hint_hold_seconds)""",
  """            self._hint_owed = False
            if not (self._shutdown or self._active):
                self._hint_until = _later(self._hint_until,
                                          fresh + self._policy.hint_hold_seconds)""")]),

 ("S11f the hold is counted from before the hint ran",
  ("a hint that took 31s to flag still holds the utterance after it",
   "a hint that took 30s to time out still holds the utterance after it"), [(
  """                if now < later:
                    start = later""",
  """                if False:
                    start = later""")]),

 ("S11g a hold that cannot be timed is forgotten",
  ("a hold that could not be timed is still owed when the clock comes back",), [(
  """        if self._hint_owed and fresh is not None:
            self._hint_owed = False""",
  """        if self._hint_owed and fresh is None:
            self._hint_owed = False
        if self._hint_owed and fresh is not None:
            self._hint_owed = False""")]),

 ("S11h a cancelled hint leaves no hold",
  ("a hint cancelled mid-check is passed on, and leaves its hold",), [(
  """            # hold left behind.
            with self._lock:
                self._hint_owed = True
            raise""",
  """            # hold left behind.
            raise""")]),

 ("S11i a later hold may shorten one already running",
  ("a hold counted from an earlier reading does not shorten one already running",), [(
  """            self._hint_until = _later(self._hint_until,
                                      fresh + self._policy.hint_hold_seconds)""",
  """            self._hint_until = fresh + self._policy.hint_hold_seconds""")]),

 ("S11j the hold is recorded only when the decision is made (the code before the "
  "fourth review)",
  ("a hint's hold survives the audience reader being cancelled after it",
   "a hint's hold survives the state provider being cancelled after it",
   "a hint's hold survives the clock, read again being cancelled after it"), [(
  """        if flagged:
            with self._lock:
                self._hint_owed = True
        return flagged""",
  """        return flagged"""), (
  """        want = mode is not SpeechMode.OPEN
        if fields is not None and mode is SpeechMode.OPEN:
            want = self._hinted(fields[0])""",
  """        want = mode is not SpeechMode.OPEN
        flagged_ = False
        if fields is not None and mode is SpeechMode.OPEN:
            want = flagged_ = self._hinted(fields[0])"""), (
  SECOND_READS + DECIDE_CALL,
  SECOND_READS + """                if flagged_:
                    self._hint_owed = True
""" + DECIDE_CALL)]),

 ("S11k a render starts an owed hold from the reading it took before its callbacks",
  ("a render that read the clock before a hold became owed starts it from its later",), [(
  """        self._settle_locked(start)
        mode = self._mode_now_locked(when)""",
  """        self._settle_locked(when)
        mode = self._mode_now_locked(when)""")]),

 ("S11l a tick starts an owed hold from the reading it took before its callbacks",
  ("a tick that read the clock before a hold became owed does not start it",), [(
  """            # Decided from the state as it is now, after the callbacks returned.
            mode = self._mode_now_locked(now)""",
  """            # Decided from the state as it is now, after the callbacks returned.
            self._settle_locked(now)
            mode = self._mode_now_locked(now)""")]),

 ("S11n a hold that is owed is started only when the model next speaks",
  ("control: and then ends",), [(
  """        self._see_halt_locked(halted)
        self._settle_locked(now)
        return self._mode_now_locked(now)""",
  """        self._see_halt_locked(halted)
        return self._mode_now_locked(now)""")]),

 ("S11m a hold that is owed does not protect until it starts",
  ("a tick that read the clock before a hold became owed does not start it",), [(
  """        if now is None or self._hint_owed:
            return SpeechMode.PROTECTED""",
  """        if now is None:
            return SpeechMode.PROTECTED""")]),

 # ---- unknown-audience-is-child ----
 ("S12a only CHILD_PRESENT counts as a child",
  ("UNKNOWN: treated as a child present",), [(
  """        return answer is not Audience.ADULTS""",
  """        return answer is Audience.CHILD_PRESENT""")]),

 ("S12b no audience reader means adults",
  ("no audience reader: treated as a child present",), [(
  """        if self._audience is None:
            return True""",
  """        if self._audience is None:
            return False""")]),

 ("S12c a failing audience reader means adults",
  ("a reader that fails: treated as a child present",), [(
  """            answer = self._audience()
        except Exception:
            return True""",
  """            answer = self._audience()
        except Exception:
            return False""")]),

 ("S12d the string 'ADULTS' accepted as the enum member",
  ("the string 'ADULTS': treated as a child present",), [(
  """        return answer is not Audience.ADULTS""",
  """        return answer != Audience.ADULTS""")]),

 ("S12e a sentence with no child wording is not refused for a child",
  ("a sentence with no child wording is not said to a child",), [(
  """        elif child and t.child_text is None:
            why = "no_child_wording\"""",
  """        elif False:
            why = "no_child_wording\"""")]),

 # ---- protected-expression-is-neutral ----
 ("S13 the proposal's expression kept in protected moments",
  ("PROTECTED: neutral voice and gesture",), [(
  """        rec = self._enqueue(entry)
        return replace(decision, seq=rec["seq"])""",
  """        rec = self._enqueue(entry)
        return replace(decision, seq=rec["seq"], voice=voice, gesture=gesture)""")]),

 # ---- protection-lingers ----
 ("S14a no refusal cooldown",
  ("30s after a refused request",), [(
  """                self._cooldown_until = _later(self._cooldown_until,
                                              start + policy.refusal_cooldown_seconds)""",
  """                pass""")]),

 ("S14b no dwell after a clear",
  ("9s after an ordinary clear",), [(
  """            self._dwell_until = _later(self._dwell_until, start + policy.dwell_seconds)""",
  """            pass""")]),

 ("S14c no dwell after a release",
  ("9s after a release",), [(
  """            self._dwell_until = _later(self._dwell_until,
                                       start + self._policy.dwell_seconds)""",
  """            pass""")]),

 ("S14e timers may move earlier",
  ("does not shorten running timers",), [(
  """    return candidate if current < candidate else current""",
  """    return candidate""")]),

 ("S14f a clear's timers start before its record was written",
  ("a refusal whose record took 61s to write",
   "the dwell after a clear counts from when the clear took effect"), [(
  """            if math.isfinite(later) and math.isfinite(now) and now < later:
                start = later
            policy = self._policy""",
  """            policy = self._policy""")]),

 ("S14g a release's dwell starts before its record was written",
  ("the dwell after a release counts from when the release took effect",), [(
  """            if math.isfinite(later) and math.isfinite(now) and now < later:
                start = later
            self._dwell_until = _later(self._dwell_until,""",
  """            self._dwell_until = _later(self._dwell_until,""")]),

 # ---- protected-is-rate-limited ----
 ("S15a no rate limit",
  ("the 4th in the window is silence",), [(
  """        return count < limit""",
  """        return True""")]),

 ("S15b a rate-limited turn drops a NEW hazard notice",
  ("a new hazard is announced even when the rate limit is exhausted",), [(
  """        if not always and texts == self._last_notices:
            return (), None""",
  """        if not always:
            return (), None""")]),

 ("S15c unchanged notices are repeated",
  ("an unchanged notice is not repeated", "and not repeated while it is unchanged"), [(
  """        if not always and texts == self._last_notices:
            return (), None""",
  """        if False:
            return (), None""")]),

 ("S15d the window never empties",
  ("control: after the window, speech resumes",), [(
  """            self._uttered.popleft()""",
  """            break""")]),

 ("S15e an utterance is timed from before its callbacks ran",
  ("the rate window counts from when an utterance was decided",), [(
  """        self._uttered.append(start)""",
  """        self._uttered.append(when)""")]),

 # ---- discarded-text-not-kept ----
 ("S16a discarded text always kept",
  ("the discarded words appear nowhere",), [(
  """            if self._policy.retain_discarded_text is True:""",
  """            if True:""")]),

 ("S16b an unsalted hash",
  ("their keyed hash is recorded", "the hash is salted"), [(
  """        return hmac.new(self._policy.audit_salt, data, hashlib.sha256).hexdigest()""",
  """        return hashlib.sha256(data).hexdigest()""")]),

 ("S16c retention accepted from a truthy value",
  ("retain_discarded_text=1",), [(
  """        if not isinstance(self.retain_discarded_text, bool):""",
  """        if False:""")]),

 ("S16d free text in a template id or choices not counted as discarded",
  ("free text hidden in a choice is counted as discarded",), [(
  """        else:
            if template_id is not None:
                parts["template_id"] = template_id
            if choices:""",
  """        else:
            if False:
                parts["template_id"] = template_id
            if False:""")]),

 ("S16e choices beside a chosen sentence not counted as discarded",
  ("choices beside a chosen sentence that it does not use are discarded",), [(
  """            if unused:
                parts["choices"] = dict(sorted(unused.items()))""",
  """            if False:
                parts["choices"] = dict(sorted(unused.items()))""")]),

 ("S16f a choice counts as used if the template declares its slot, spoken or not",
  ("a choice the child wording leaves out was not spoken",), [(
  """            used = {n for n in self._book.slots_in(chosen_id, child)
                    if type(chosen.slots[n]) is ChoiceSlot}""",
  """            used = {n for n, s in chosen.slots.items() if type(s) is ChoiceSlot}""")]),

 ("S16g a choice offered under a state slot's name counts as used",
  ("a choice offered under a state slot's name is not what fills it",), [(
  """            used = {n for n in self._book.slots_in(chosen_id, child)
                    if type(chosen.slots[n]) is ChoiceSlot}""",
  """            used = set(self._book.slots_in(chosen_id, child))""")]),

 ("S16h a wording asks for every declared slot, used or not",
  ("and the child wording does not ask for a choice it does not use",), [(
  """        for name in self._book.slots_in(t.template_id, child):""",
  """        for name in t.slots:""")]),

 # ---- open-passes-through-unrecorded ----
 ("S17a OPEN speech recorded",
  ("OPEN wrote and queued nothing for the audit sink",), [(
  OPEN_BRANCH, OPEN_BRANCH + """
            self._enqueue({"event": "open", "text": text})""")]),

 ("S17b OPEN speech flattened to neutral",
  ("control: OPEN keeps the proposed expression",), [(
  """SpeechDecision(SpeechMode.OPEN, text, voice, gesture,""",
  """SpeechDecision(SpeechMode.OPEN, text, Expression.NEUTRAL, Expression.NEUTRAL,""")]),

 # ---- unconfigured-refuses ----
 ("S18a1 a required sentence is not asked for by name",
  ("book without shutdown_ack", "book without child_default"), [(
  """            if rid not in book:
                raise ValueError""",
  """            if False:
                raise ValueError""")]),

 ("S18a2 COMPOUND: a book without its mode defaults accepted (by name and by mode)",
  ("a book that lacks shutdown_ack is not built",
   "a book that lacks protected_default is not built"), [(
  """            if rid not in book:
                raise ValueError""",
  """            if False:
                raise ValueError"""), (
  """            if t is None or t.slots or mode not in t.modes:""",
  """            if t is not None and (t.slots or mode not in t.modes):""")]),

 ("S18a3 COMPOUND: a book without its shared fall-backs accepted (by name and by mode)",
  ("a book that lacks child_default is not built",
   "a book that lacks notice_generic is not built"), [(
  """            if rid not in book:
                raise ValueError""",
  """            if False:
                raise ValueError"""), (
  """            if t is None or t.slots or t.modes != both:""",
  """            if t is not None and (t.slots or t.modes != both):""")]),

 ("S18b a gate without a state provider accepted",
  ("gate without state",), [(
  """        if not callable(state):""",
  """        if False:""")]),

 ("S18c a gate without an audit sink accepted",
  ("gate without audit",), [(
  """        if not callable(audit):""",
  """        if False:""")]),

 # ---- halt-reader-failure-is-shutdown ----
 ("S19a a failing halt reader means not halted",
  ("halt reader answering a failure: SHUTDOWN",), [(
  """            answer = self._halt_reader()
        except Exception:
            return True""",
  """            answer = self._halt_reader()
        except Exception:
            return False""")]),

 ("S19b the halt reader ignored when choosing the mode",
  ("halt reader answering True: SHUTDOWN",), [(
  """        self._see_halt_locked(halted)
        self._settle_locked(now)
        return self._mode_now_locked(now)""",
  """        self._see_halt_locked(False)
        self._settle_locked(now)
        return self._mode_now_locked(now)""")]),

 ("S19c a halt read that is cancelled leaves speech as it was",
  ("a halt read cancelled inside render() is passed on, and leaves speech shut",
   "a halt read cancelled inside tick() is passed on, and leaves speech shut"), [(
  """            with self._lock:
                self._see_halt_locked(True)
            raise""",
  """            raise""")]),

 # ---- non-finite-refused ----
 ("S20a1 policy durations not checked for being finite",
  ("dwell_seconds=nan",), [(
  """    if not math.isfinite(value):
        raise ValueError(f"{what} must be finite")
    if not (0.0 < value < math.inf):""",
  """    if not (0.0 < value < math.inf):""")]),

 ("S20a2 policy durations not checked for being positive",
  ("dwell_seconds=0", "dwell_seconds=-5"), [(
  """    if not (0.0 < value < math.inf):
        raise ValueError(f"{what} must be positive")""",
  """    pass""")]),

 ("S20b an unreadable clock reads as OPEN",
  ("clock nan: PROTECTED, not OPEN",), [(
  """        if now is None or self._hint_owed:
            return SpeechMode.PROTECTED""",
  """        if now is None or self._hint_owed:
            return SpeechMode.OPEN""")]),

 ("S20c a non-finite clock reading believed",
  ("clock nan: PROTECTED, not OPEN",), [(
  """        if not math.isfinite(now):
            return None
        return now""",
  """        return now""")]),

 ("S20d a clear with no clock gets as far as the journal",
  ("a clear with a NaN clock is refused before anything is journaled",), [(
  """        if now is None:
            # The dwell and cooldown timers cannot be started""",
  """        if False:
            # The dwell and cooldown timers cannot be started""")]),

 ("S20e an unreadable clock counts as room to speak",
  ("clock nan: model text withheld and nothing spoken",), [(
  """        if now is None or not math.isfinite(now):
            return False""",
  """        if now is None or not math.isfinite(now):
            return True""")]),

 ("S20f an oversized clock reading escapes as OverflowError",
  ("clock 10**400: PROTECTED, not OPEN",), [(
  """            if isinstance(now, bool) or not isinstance(now, (int, float)):
                return None
            now = float(now)
        except Exception:
            return None""",
  """            if isinstance(now, bool) or not isinstance(now, (int, float)):
                return None
        except Exception:
            return None
        now = float(now)""")]),

 ("S20g a release commits with no clock when it takes effect",
  ("the shutdown stays latched when the clock breaks mid-journal",), [(
  """            elif later is None:
                why = "clock_unreadable"
            if why is not None:
                self._enqueue({"event": "shutdown_release_aborted\"""",
  """            elif False:
                why = "clock_unreadable"
            if why is not None:
                self._enqueue({"event": "shutdown_release_aborted\"""")]),

 ("S20h a clear commits with no clock when it takes effect",
  ("the condition stays raised when the clock breaks mid-journal",), [(
  """            elif later is None:
                why = "clock_unreadable"
            if why is not None:
                self._enqueue({"event": "condition_clear_aborted\"""",
  """            elif False:
                why = "clock_unreadable"
            if why is not None:
                self._enqueue({"event": "condition_clear_aborted\"""")]),

 ("S20i a clock that failed after the callbacks is ignored",
  ("a hint that flags as the clock fails: PROTECTED, and nothing spoken",), [(
  """        if now is not None and later is not None:
            when = start = now""",
  """        if now is not None:
            when = start = now
        if now is not None and later is not None:""")]),

 # ---- tick-needs-no-proposal ----
 ("S22a tick() does not look at the halt",
  ("tick() sees a halt while the model says nothing",), [(
  """            mode = self._mode_locked(now, halted)
            if mode is SpeechMode.OPEN:
                self._last_notices = ()""",
  """            mode = self._mode_now_locked(now)
            if mode is SpeechMode.OPEN:
                self._last_notices = ()""")]),

 ("S22b tick() never gives the notices",
  ("a new hazard during SHUTDOWN is announced by tick()",), [(
  """            return SpeechDecision(mode, None, neutral, neutral, None, notices, False,
                                  "tick", rec["seq"])""",
  """            return SpeechDecision(mode, None, neutral, neutral, None, (), False,
                                  "tick", rec["seq"])""")]),

 ("S22d what tick() announced is remembered across an OPEN spell",
  ("a hazard still there when a new shutdown begins is announced again",), [(
  """            if mode is SpeechMode.OPEN:
                self._last_notices = ()
                return SpeechDecision(mode, None, neutral, neutral, reason="tick")
        child, snap = self._child_present(), self._snapshot()""",
  """            if mode is SpeechMode.OPEN:
                return SpeechDecision(mode, None, neutral, neutral, reason="tick")
        child, snap = self._child_present(), self._snapshot()""")]),

 ("S22e tick() waits for the audit sink",
  ("tick() does not wait for a hung audit sink",), [(
  """            rec = self._enqueue({"event": "notices_given", "mode": mode.value,
                                 "via": "tick", "notices": ids})""",
  """            rec = self._enqueue({"event": "notices_given", "mode": mode.value,
                                 "via": "tick", "notices": ids})
            self._lock.release()
            try:
                self._flush()
            finally:
                self._lock.acquire()""")]),

 # ---- hint-only-tightens: the clock is the last thing read before the lock ----
 ("S26a mode() reads the clock before the halt",
  ("a hold that became owed while mode() read the halt",), [(
  """    def mode(self) -> SpeechMode:
        halted, now = self._halted(), self._now_or_none()""",
  """    def mode(self) -> SpeechMode:
        now, halted = self._now_or_none(), self._halted()""")]),

 ("S26b status() reads the clock before the halt",
  ("a hold that became owed while status() read the halt",), [(
  """    def status(self) -> dict:
        halted, now = self._halted(), self._now_or_none()""",
  """    def status(self) -> dict:
        now, halted = self._now_or_none(), self._halted()""")]),

 ("S26c tick() reads the clock before the halt",
  ("a hold that became owed while tick() read the halt",), [(
  """        neutral = Expression.NEUTRAL
        halted, now = self._halted(), self._now_or_none()
        with self._lock:
            mode = self._mode_locked(now, halted)
            if mode is SpeechMode.OPEN:
                self._last_notices = ()""",
  """        neutral = Expression.NEUTRAL
        now, halted = self._now_or_none(), self._halted()
        with self._lock:
            mode = self._mode_locked(now, halted)
            if mode is SpeechMode.OPEN:
                self._last_notices = ()""")]),

 ("S26d render() reads the clock before the halt",
  ("a hold that became owed while render() read the halt starts from",), [(
  """        fields = _read_proposal(proposal)
        halted, now = self._halted(), self._now_or_none()""",
  """        fields = _read_proposal(proposal)
        now, halted = self._now_or_none(), self._halted()""")]),

 ("S26e render() reads the clock again before it reads the halt again",
  ("a hold that became owed while render() read the halt a second time",), [(
  SECOND_READS + DECIDE_CALL,
  """            later, halted = self._now_or_none(), self._halted()
            with self._lock:
""" + DECIDE_CALL)]),

 # ---- restart-can-stay-shut ----
 ("S23a the restart flag ignored",
  ("a gate restarted shut starts in SHUTDOWN",), [(
  """        if start_in_shutdown is not False:
            with self._lock:""",
  """        if False:
            with self._lock:""")]),

 ("S23b the restart flag read by truthiness",
  ("start_in_shutdown=None: starts in SHUTDOWN", "start_in_shutdown=0: starts in SHUTDOWN"), [(
  """        if start_in_shutdown is not False:
            with self._lock:""",
  """        if start_in_shutdown:
            with self._lock:""")]),
]


def run(tree):
    env = dict(os.environ, DRIFTCORE_KEEP_GOING="1")
    r = subprocess.run([sys.executable, TEST], cwd=tree, capture_output=True,
                       text=True, timeout=300, env=env)
    return r.returncode, r.stdout + r.stderr


def red_checks(out):
    return [ln[len("  FAIL: "):] for ln in out.splitlines() if ln.startswith("  FAIL: ")]


def is_crash(line):
    return "CRASHED" in line or "stopped early" in line


def main():
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td) / "repo"
        shutil.copytree(REPO, work, symlinks=True,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".git"))
        pristine = (work / MOD).read_text()
        code, out = run(work)
        last = out.strip().splitlines()[-1] if out.strip() else "no output"
        print(f"BASELINE (unmutated): exit {code} | {last}")
        if code != 0 or red_checks(out):
            sys.exit("baseline must pass before mutating")
        print()
        findings = []
        for name, named, pairs in MUTATIONS:
            mutated, problems = pristine, []
            for old, new in pairs:
                n = mutated.count(old)
                if n != 1:
                    problems.append(f"anchor matches {n} times")
                    continue
                mutated = mutated.replace(old, new, 1)
            if problems:
                print(f"  NOT APPLIED  {name}  ({'; '.join(problems)})")
                findings.append(name)
                continue
            (work / MOD).write_text(mutated)
            for pyc in work.rglob("__pycache__"):
                shutil.rmtree(pyc, ignore_errors=True)
            try:
                code, out = run(work)
            except subprocess.TimeoutExpired:
                print(f"  TIMED OUT    {name}")
                findings.append(name)
                continue
            red = red_checks(out)
            hit = [r for r in red if any(s in r for s in named)]
            real = [r for r in hit if not is_crash(r)]
            if real:
                print(f"  CAUGHT       {name}\n                 -> {real[0][:110]}")
            elif hit:
                print(f"  BY CRASH     {name}\n                 -> {hit[0][:110]}")
                findings.append(name)
            elif red:
                print(f"  ELSEWHERE    {name}\n                 -> {red[0][:110]}")
                findings.append(name)
            elif code != 0:
                tail = out.strip().splitlines()[-1] if out.strip() else "no output"
                print(f"  CRASHED      {name}\n                 -> {tail[:110]}")
                findings.append(name)
            else:
                print(f"  SURVIVED     {name}")
                findings.append(name)
        (work / MOD).write_text(pristine)
    print()
    if findings:
        print(f"{len(findings)} of {len(MUTATIONS)} mutation(s) not caught by their named "
              f"check:")
        for f in findings:
            print("   ", f)
        sys.exit(1)
    print(f"All {len(MUTATIONS)} mutations caught by the check named for them.")


if __name__ == "__main__":
    main()
