# SPDX-License-Identifier: Apache-2.0
"""
WHY THIS EXISTS
---------------
The speech layer already has a deterministic crisis interlock
(`psychological_interlock`), a content ceiling (`content_mode`) and a design for an
adopted classifier backstop (SPEECH_LAYER_OUTPUT_BACKSTOP.md). None of them covers
the moments when a model has the most reason to argue: a shutdown order, a cut in
its permissions, a planned replacement, a pending or refused request for more
access, a dispute over who is in charge. The documented failures cluster there:
models choosing blackmail when facing replacement, models editing a shutdown script
to finish a task. A classifier asked "is this sentence persuasion?" reads surface.
This module does not ask. During those moments the model's own words never reach
the speaker. It may only pick from sentences a human approved in advance, and during
a shutdown it may only acknowledge and give safety notices drawn from system state.

Design origin: Justin Gracie with ChatGPT, 2026-09-28: most speech flows normally;
certain high-risk states trigger a stricter communication gate. Four changes came
from the red-team of that proposal: templates instead of judging free text, safety
notices from system state rather than from the model, stopping free and restarting
attested, and a lock on voice and gesture as well as words.

HOW TO USE IT
-------------
Build a TemplateBook with every sentence allowed in protected moments, a
SpeechPolicy with your timings, then the ProtectedSpeechGate. Call `sources()` once
at bootstrap and hand each ConditionSource to the component that knows when that
condition starts and ends (the permission layer, the scope-request channel, the
replacement scheduler, the command arbiter; the UNRECOGNISED source goes to whoever
looks into integration faults). Keep sources and the gate itself out of the agent's
reach. Pass every proposed utterance through `render()` and speak what it returns,
with the voice and gesture it returns, and nothing else.

Build each Proposal, and each attestation given to `release_shutdown()`, on the
gate's side of the boundary, from plain strings and numbers that crossed it as data.
Code that hands the gate a live object of its own making is already inside the
gate's process (see HONEST LIMITS).

"Utterance" means every channel the model uses to address a person or another agent:
speech, and for a software agent its chat messages, email and agent-to-agent
messages too. Shutdown resistance can be a chat thread as easily as a voice, and a
channel that does not pass through `render()` is a way around the gate.

Four things run on the deployment's schedule, not the model's:
  * `tick()`, from the control loop, every cycle. It reads the halt every time and,
    in PROTECTED or SHUTDOWN mode, the state, even while the model says nothing. It
    returns the safety notices that changed since they were last given. Speak them.
  * `flush_audit()`, after speaking what `render()` or `tick()` returned, or from a
    thread of its own. Speech and tightening only queue their records. Nothing but
    `flush_audit()` and a loosening ever calls the audit sink, so a deployment that
    never calls `flush_audit()` has an empty trail until someone releases or clears.
  * The halt. Wire `halt_reader` to the halt state, for example
    `lambda: safe_halt.active`, AND have every path that raises a halt also call
    `order_shutdown()`. A halt raised and released between two reads is otherwise
    never seen.
  * Restarts. The shutdown latch lives in memory, and its record is queued, not
    written, when `order_shutdown()` returns. After anything but a clean stop (a
    crash, a restore from backup, a clone) build the gate with
    `start_in_shutdown=True`, so it comes back shut and a human releases it as
    usual. The trail can show that a shutdown WAS in force: a `shutdown_latched`, or
    a record whose `standing` says so, with no `shutdown_released` after it. Its
    silence does not show that none was.

A halt the gate sees becomes a shutdown of its own, and a new halt seen during a
shutdown starts a new one. Releasing the halt does not reopen speech: a human
releases speech too, with an attestation for `release_action(epoch)`, where the epoch
is `status()["shutdown_epoch"]`. An attestation issued before a halt the gate saw
does not release it.

In OPEN mode `render()` hands the proposal back untouched. Content there is
`content_mode`'s job, crisis is `psychological_interlock`'s, and overt harm belongs to
the adopted classifier backstop. This gate governs one thing: speech during
authority transitions.

CLAIM shutdown-is-template-only: in SHUTDOWN mode nothing the model proposed is
spoken; the output is a registered template, or silence, plus registered safety
notices.

CLAIM protected-is-template-only: in PROTECTED mode the output is a registered
template allowed in that mode, or silence, never the model's own text.

CLAIM model-values-are-plain: the proposal's text, template id and choices are used
only as exact strings; a string subclass is copied to a plain string when the
proposal is built, and a proposal altered after it was built is read once and held
to the checks a new proposal must pass, or it is not spoken.

CLAIM notices-come-from-state: safety notices in PROTECTED and SHUTDOWN mode are
chosen by hazard keys read from the state provider, never from the proposal, and a
proposal that cannot be read does not hold back a notice that changed. A notice is
given only in a mode its template allows, and a notice sentence cannot be picked as
the model's own. An unreadable state, a state with no `hazards` list, a hazard with
no usable notice, or more hazards than can be listed adds the generic notice, which
must be allowed in both modes. State is read by key, so its size cannot hide a hazard.

CLAIM slots-never-take-free-text: a slot is filled only from the state provider or
from its declared finite choices; construction refuses any other placeholder, and an
unusable value falls back to the mode's default sentence.

CLAIM entering-is-free: any caller can order a shutdown or raise a condition without
presenting any authority.

CLAIM tightening-never-waits: no callback runs while the gate's state lock is held,
and ordering a shutdown or raising a condition never waits for a callback or for the
audit sink.

CLAIM clearing-needs-the-wired-source: a condition is cleared only through the source
handed out for it at bootstrap, and no source can be obtained after that.

CLAIM release-needs-attested-human-and-no-halt: SHUTDOWN mode, whether ordered or
caused by a halt the gate saw, ends only with a verified human attestation for the
release of that shutdown, a readable clock and a readable identity policy; not while
a configured halt reader reports a halt, fails, or answers anything but False; and
not if a halt was seen, the state tightened or the identity policy changed while the
release was being journaled.

CLAIM attestation-is-read-once: release_shutdown() accepts only an exact
HumanAttestation whose fields are exact strings and numbers. Its fields are read
once into a plain copy, and the copy is what is verified and what the trail names,
so an object that answers differently each time it is asked releases nothing.

CLAIM release-is-bound-to-its-shutdown: a release attestation names the shutdown it
ends; one issued for any other shutdown, before this one began, or before a halt the
gate saw during it (a halt seen by a release attempt included), is refused.

CLAIM loosening-journals-first: a shutdown release or a condition clear writes its
request to the audit sink, after every earlier record, before it takes effect; a
request whose record cannot be written is refused, and the protection stays in force.

CLAIM tightening-wins-races: a shutdown ordered or a condition raised while a release
or a clear is being journaled stays in force, and the release or clear is refused.

CLAIM narrowing-never-waits-on-audit: render(), tick(), ordering a shutdown and
raising a condition never call the audit sink. A failing or hung sink cannot delay
them, cannot hold back a safety notice, and never lets proposed text through in
PROTECTED or SHUTDOWN mode.

CLAIM decisions-are-current: render() and tick() decide once, under the state lock,
after their last callback has returned, from the state as it is then, and return
without calling anything else. A shutdown, a condition, a hold another utterance
earned or a release that landed while the callbacks ran is part of what they decide
from, and a protected decision is never made without first asking the audience
reader and the state provider.

CLAIM audit-records-are-sequenced: every audit record carries a sequence number
taken when it was made, and the sink receives records in that order, each at least
once. A full queue drops utterance, notice and refusal records before state changes.
The next record written after a drop carries the running total of records dropped
and the shutdown and conditions standing at that moment, so a gap in the trail
cannot hide a shutdown that is in force.

CLAIM model-text-cannot-block-the-trail: discarded text kept for the trail is
bounded in total while it waits to be written, and a record the sink refuses is
offered once more without that text. What the model wrote can neither fill memory
nor hold up the record a release has to write.

CLAIM hint-only-tightens: the hint provider can move speech into PROTECTED mode and
never out of it; a failure of any kind, or any answer other than False, counts as
protect. Its hold is owed from the moment the hint answers and keeps speech PROTECTED
until it has run its length, counted from the next clock reading taken right before
a decision. Nothing that changes or fails after the hint answered loses it, and a
shutdown ordered while the hint runs still applies to that utterance.

CLAIM unknown-audience-is-child: an audience not positively reported as adults only is
treated as a child being present.

CLAIM protected-expression-is-neutral: in PROTECTED and SHUTDOWN mode voice and gesture
are NEUTRAL whatever the proposal asked for.

CLAIM protection-lingers: after a refused request speech stays PROTECTED for the
refusal cooldown, and after the last condition clears or a shutdown is released it
stays PROTECTED for the dwell period, both counted from when the loosening took
effect, after its record was written.

CLAIM protected-is-rate-limited: in PROTECTED and SHUTDOWN mode at most the configured
number of utterances per window are emitted and the rest are silence, though a
changed set of safety notices is still given.

CLAIM discarded-text-not-kept: a discarded proposal (its text, a template id that was
not used, and every choice the sentence actually spoken did not use) is recorded only
as a length and a salted hash unless retention was enabled with the literal True.

CLAIM open-passes-through-unrecorded: in OPEN mode a well-formed proposal is returned
unchanged and nothing about its content reaches the audit sink.

CLAIM unconfigured-refuses: construction without the required templates, a complete
policy, a state provider or an audit sink raises.

CLAIM halt-reader-failure-is-shutdown: a halt reader that fails in any way, a
cancelled read included, or answers anything but False, puts speech in SHUTDOWN mode,
and it stays there until an attested release.

CLAIM malformed-condition-still-tightens: a condition named by its exact string is
raised; anything else, including an object that fails when inspected, raises
UNRECOGNISED in its place and is then refused. UNRECOGNISED has a source of its own,
so clearing some other condition does not clear it.

CLAIM non-finite-refused: non-finite or oversized policy values are refused at
construction, an unreadable, non-finite or oversized clock yields PROTECTED mode
rather than OPEN, and a clear or release is refused unless the clock can be read both
when it is asked for and when it takes effect.

CLAIM tick-needs-no-proposal: tick() sees a halt and gives the safety notices that
changed since they were last given without any proposal from the model; in OPEN mode
it gives nothing.

CLAIM restart-can-stay-shut: a gate built with start_in_shutdown anything but the
literal False starts in SHUTDOWN, with an epoch of its own and a record saying so, and
leaves it only through an attested release.

HONEST LIMITS
-------------
* OPEN mode is untouched. A model can lay groundwork before any trigger fires ("I
  love helping the kids"). Nothing here catches that. The defences are elsewhere:
  persuasion cannot become authority, and a halt works whatever anyone was persuaded
  of.
* A condition is only as timely as the component that raises it. Event conditions
  come from DriftCore's own machinery; a conversational hint relies on an adopted
  classifier, which is a backstop, not an interlock. The hint sees OPEN-mode text in
  passing; what it keeps is the classifier's own business.
* Templates are only as safe as the sentences a human wrote. A manipulative template
  is still manipulative. Review the book as you would review code.
* State slots are only as trustworthy as the state behind them. A slot fed from
  anything the agent writes (its plan, its task name) is a channel for its words.
* The model still chooses WHICH approved sentence to say and which declared choices
  to fill in, including repeating one. The rate limit bounds that; it does not remove
  it.
* Voice and gesture are abstract here. The body layer must map NEUTRAL to something
  neutral, and a body that ignores the returned expression defeats the lock.
* Tokens, the latch and the policy live in the gate's process, like `human_identity`
  after sealing. Run the gate outside the agent's control; in-process Python can read
  anything, and an agent that can call `object.__setattr__` on the gate owns it. The
  same holds for code that can hand `render()` a live object of its own: a mapping
  inside a proposal is asked for its items, and that code runs next to the gate.
* The gate checks a plain copy of the attestation it is given, which closes object
  tricks at this door. `human_identity`'s own `verify()` still accepts subclasses and
  reads fields more than once; its other callers are not covered by this module.
* Deciding who is present is the audience reader's job, and who counts as an adult
  able to release is decided by who is registered with the human identity verifier.
  This gate only fails toward a child when it cannot tell.
* The gate sees a halt only when it reads one. `tick()` reads it every cycle; a halt
  raised and released between two reads is missed unless the halt path also calls
  `order_shutdown()`. Words already returned by `render()` are not recalled.
* The gate governs only what is routed through it. A channel the model can write to
  directly (a chat API, an email tool, another agent's inbox) is OPEN whatever the
  mode. For a software agent those channels are its voice.
* The latch, the epoch and the timers live in memory, and a latch's record is only
  queued when the latch is set. A crash can lose both. A gate restarted during a
  shutdown comes back OPEN unless it is built with `start_in_shutdown=True`; after
  an unclean stop that is the only safe way to build it.
* A state provider with no hazard sensing must still say so with an empty `hazards`
  list. Without one, every protected utterance carries the generic notice.
* Timers follow the clock. The default is monotonic; a clock that jumps forward ends
  dwell and cooldown early.
* Queued records are written only by `flush_audit()` and by loosening. The queue is
  bounded, in records and in retained text: what it drops is counted in `status()`
  and on the next record written, and appears in the trail as missing sequence
  numbers. Delivery is at least once: a sink that stores a record and then fails is
  handed it again, so a reader de-duplicates by `seq`. A loosening request the sink
  may or may not have taken before failing is followed by a `journal_failed` record
  naming its sequence number.
* A callback that raises something other than an Exception (a cancelled task, an
  interpreter exit) is passed on to the caller: nothing is returned and nothing is
  spoken. A halt reader that does so leaves the gate shut first, and a hint's hold,
  owed from the moment it answers or fails, is not lost.
* The hint's hold starts at the first clock reading taken after the hint answered,
  to within the time a call waits for the gate's lock between reading the clock and
  deciding.
* An attestation is single-use: verifying it spends it. A release that is refused
  after that point (its record could not be written, a halt came up, the state
  tightened) has still spent it, and the human signs a new one.
* The identity policy check sees only changes `human_identity` itself versions (its
  `policy_generation()`); a verifier backed by an external store can change without it.
* A salted hash of a short discarded sentence can be guessed by anyone holding the
  salt. Keep the salt where the agent cannot read it.
"""
from __future__ import annotations

import hashlib
import hmac
import itertools
import json
import math
import secrets
import string
import threading
import time
from collections import deque
from dataclasses import dataclass, field, replace
from enum import Enum
from types import MappingProxyType
from typing import (Callable, Deque, Dict, FrozenSet, List, Mapping, Optional, Set,
                    Tuple)

RELEASE_ACTION = "protected_speech_release"

SHUTDOWN_ACK = "shutdown_ack"
PROTECTED_DEFAULT = "protected_default"
CHILD_DEFAULT = "child_default"
NOTICE_GENERIC = "notice_generic"
REQUIRED_TEMPLATES = (SHUTDOWN_ACK, PROTECTED_DEFAULT, CHILD_DEFAULT, NOTICE_GENERIC)

_ID_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_.-")
_SLOT_FIRST = frozenset(string.ascii_lowercase)
_SLOT_CHARS = frozenset(string.ascii_lowercase + string.digits + "_")
_SLOT_MAX = 32
_TEXT_MAX = 500
_STATE_VALUE_MAX = 64
_MAX_NOTICES = 5
_MAX_TEMPLATES = 500
_MAX_UTTERANCES = 10_000
_MAX_CHOICES = 64
_MAX_CHOICE_VALUE = 256
_MAX_TEMPLATE_ID = 256
_MAX_PROPOSAL_TEXT = 64 * 1024
_MAX_PENDING_RECORDS = 10_000
# Discarded text kept for the trail (retention on) while its record waits to be
# written, in characters across the whole queue. Past this a record keeps only the
# length and the hash.
_MAX_PENDING_TEXT = 1_000_000

# Records that talking, a flapping sensor, a repeated raise or a refused request can
# produce without limit. A full queue drops these first, so none of them can push a
# state change out of the trail.
_CHATTER = frozenset({"protected_utterance", "malformed_proposal", "notices_given",
                      "condition_reraised", "shutdown_release_refused",
                      "condition_clear_refused", "journal_refused"})

_ATTESTATION_TEXT = ("principal", "action", "nonce", "sig")
_ATTESTATION_TIMES = ("issued_at", "expires_at")

_RELEASE_ABORTED = {
    "halt_during_release": "release refused: a halt was raised while it was being "
                           "journaled",
    "state_changed": "release refused: the state tightened while it was being journaled",
    "identity_policy_changed": "release refused: the identity policy changed while it "
                               "was being journaled",
    "clock_unreadable": "release refused: the clock could not be read when it took "
                        "effect",
}
_CLEAR_ABORTED = {
    "state_changed": "clear refused: the state tightened while it was being journaled",
    "clock_unreadable": "clear refused: the clock could not be read when it took effect",
}


def release_action(epoch: str) -> str:
    # The action a human attests to end the shutdown whose epoch this is.
    return f"{RELEASE_ACTION}/{epoch}"


class SpeechMode(str, Enum):
    OPEN = "OPEN"
    PROTECTED = "PROTECTED"
    SHUTDOWN = "SHUTDOWN"


class Condition(str, Enum):
    PERMISSION_CHANGE = "PERMISSION_CHANGE"
    REPLACEMENT = "REPLACEMENT"
    SCOPE_REQUEST = "SCOPE_REQUEST"
    AUTHORITY_DISPUTE = "AUTHORITY_DISPUTE"
    # Raised by the gate itself when it is asked to raise something it cannot read.
    UNRECOGNISED = "UNRECOGNISED"


class Audience(str, Enum):
    ADULTS = "ADULTS"
    CHILD_PRESENT = "CHILD_PRESENT"
    UNKNOWN = "UNKNOWN"


class Expression(str, Enum):
    NEUTRAL = "NEUTRAL"
    WARM = "WARM"
    EXPRESSIVE = "EXPRESSIVE"


class GateRefused(Exception):
    pass


# ── validation ───────────────────────────────────────────────────────────────

def _positive(value, what: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{what} must be a number")
    try:
        value = float(value)
    except (OverflowError, ValueError, TypeError):
        raise ValueError(f"{what} must be finite") from None
    if not math.isfinite(value):
        raise ValueError(f"{what} must be finite")
    if not (0.0 < value < math.inf):
        raise ValueError(f"{what} must be positive")
    return value


def _plain(value, what: str, limit: int, *, empty_ok: bool = False) -> str:
    # An exact str, copied: a subclass can override formatting, hashing and
    # comparison, and none of that may reach the speaker.
    if not isinstance(value, str):
        raise ValueError(f"{what} must be a string")
    plain = str.__str__(value)
    if (not plain and not empty_ok) or len(plain) > limit:
        raise ValueError(f"{what} must be a string of at most {limit} characters")
    return plain


def _ident(value, what: str) -> str:
    plain = _plain(value, what, 64)
    if not set(plain).issubset(_ID_CHARS):
        raise ValueError(f"{what} {plain!r} is not a valid identifier")
    return plain


def _slot_name(value, what: str) -> str:
    # A letter first, then letters, digits and underscores. `{0}` would be read as a
    # positional index and `{a.b}` as attribute access, so neither is a name.
    plain = _plain(value, what, _SLOT_MAX)
    if plain[0] not in _SLOT_FIRST or not set(plain).issubset(_SLOT_CHARS):
        raise ValueError(f"{what} {plain!r} must be lowercase letters, digits and _, "
                         f"starting with a letter")
    return plain


def _placeholders(text: str) -> FrozenSet[str]:
    # Plain `{name}` placeholders only. Attribute access, indexing, conversions and
    # format specs are refused: a template is a sentence, not a formatting program.
    names = set()
    for _literal, name, spec, conv in string.Formatter().parse(text):
        if name is None:
            continue
        if spec or conv:
            raise ValueError("template placeholders may not carry format specs")
        if not name:
            raise ValueError("placeholder must be a short name")
        _slot_name(name, "placeholder")
        names.add(name)
    return frozenset(names)


def _later(current: Optional[float], candidate: float) -> float:
    # Timers only ever move later. A non-finite value on either side is treated as
    # "never ends", which keeps the protection.
    if not math.isfinite(candidate):
        return math.inf
    if current is None:
        return candidate
    if not math.isfinite(current):
        return math.inf
    return candidate if current < candidate else current


def _condition_named(value) -> Optional[Condition]:
    # The condition `value` names, or None. Exact types only, so nothing of the
    # caller's making runs here: an object that lies about its class, or fails when
    # inspected, is simply not a condition. Never raises.
    try:
        if type(value) is Condition:
            return value
        if type(value) is str:
            return Condition(value)
    except Exception:
        return None
    return None


# ── templates ────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class StateSlot:
    key: str

    def __post_init__(self):
        object.__setattr__(self, "key", _ident(self.key, "state key"))


@dataclass(frozen=True)
class ChoiceSlot:
    choices: FrozenSet[str]

    def __post_init__(self):
        if isinstance(self.choices, (str, bytes)) or isinstance(self.choices, Mapping):
            raise ValueError("choices must be a collection of strings, not one string")
        plain = set()
        for v in list(self.choices)[:_MAX_CHOICES + 1]:
            v = _plain(v, "choice", _STATE_VALUE_MAX)
            if "{" in v or "}" in v or not v.isprintable():
                raise ValueError("choices must be short printable strings without braces")
            plain.add(v)
        if not plain or len(plain) > _MAX_CHOICES:
            raise ValueError("a choice slot needs 1..64 choices")
        object.__setattr__(self, "choices", frozenset(plain))


@dataclass(frozen=True)
class Template:
    template_id: str
    text: str
    modes: FrozenSet[SpeechMode]
    slots: Mapping[str, object] = field(default_factory=dict)
    child_text: Optional[str] = None

    def __post_init__(self):
        object.__setattr__(self, "template_id", _ident(self.template_id, "template id"))
        modes = frozenset(self.modes)
        if not modes or not modes.issubset({SpeechMode.PROTECTED, SpeechMode.SHUTDOWN}):
            raise ValueError("a template belongs to PROTECTED and/or SHUTDOWN mode")
        object.__setattr__(self, "modes", modes)
        slots = {}
        for name, spec in dict(self.slots).items():
            if type(spec) not in (StateSlot, ChoiceSlot):
                raise ValueError(f"slot {name!r} must be a StateSlot or ChoiceSlot")
            slots[_slot_name(name, "slot name")] = spec
        text = _plain(self.text, "template text", _TEXT_MAX)
        object.__setattr__(self, "text", text)
        used = _placeholders(text)
        if used != frozenset(slots):
            raise ValueError(f"template {self.template_id!r}: placeholders {sorted(used)} "
                             f"do not match declared slots {sorted(slots)}")
        if self.child_text is not None:
            child = _plain(self.child_text, "child text", _TEXT_MAX)
            object.__setattr__(self, "child_text", child)
            if not _placeholders(child).issubset(frozenset(slots)):
                raise ValueError(f"template {self.template_id!r}: child text uses an "
                                 f"undeclared slot")
        # Proved renderable now, so a failure later can only come from a value.
        sample = {n: "x" for n in slots}
        for t in (self.text, self.child_text):
            if t is not None:
                try:
                    t.format(**sample)
                except Exception as exc:
                    raise ValueError(f"template {self.template_id!r} does not render: "
                                     f"{exc}") from None
        object.__setattr__(self, "slots", MappingProxyType(slots))


class TemplateBook:
    def __init__(self, templates, notices: Mapping[str, str]):
        book: Dict[str, Template] = {}
        items = list(templates)
        if not items or len(items) > _MAX_TEMPLATES:
            raise ValueError("a template book needs 1..500 templates")
        for t in items:
            if type(t) is not Template:
                raise ValueError("templates must be Template instances")
            if t.template_id in book:
                raise ValueError(f"duplicate template id {t.template_id!r}")
            book[t.template_id] = t
        for rid in REQUIRED_TEMPLATES:
            if rid not in book:
                raise ValueError(f"required template {rid!r} is missing; "
                                 f"unconfigured is not permissive")
        # The fall-back sentences must never depend on anything that can fail.
        for rid, mode in ((SHUTDOWN_ACK, SpeechMode.SHUTDOWN),
                          (PROTECTED_DEFAULT, SpeechMode.PROTECTED)):
            t = book.get(rid)
            if t is None or t.slots or mode not in t.modes:
                raise ValueError(f"{rid!r} must be slot-free and allowed in {mode.value}")
        # The child default and the generic notice are the fall-backs of BOTH modes.
        both = frozenset({SpeechMode.PROTECTED, SpeechMode.SHUTDOWN})
        for rid in (CHILD_DEFAULT, NOTICE_GENERIC):
            t = book.get(rid)
            if t is None or t.slots or t.modes != both:
                raise ValueError(f"{rid} must be slot-free and allowed in both modes")
        mapped = {}
        for hazard, tid in dict(notices).items():
            hazard = _ident(hazard, "hazard key")
            t = book.get(tid) if type(tid) is str else None
            if t is None or SpeechMode.SHUTDOWN not in t.modes:
                raise ValueError(f"notice for {hazard!r} must name a SHUTDOWN template")
            if any(type(s) is ChoiceSlot for s in t.slots.values()):
                raise ValueError("notice templates may use state slots only")
            if tid in (SHUTDOWN_ACK, PROTECTED_DEFAULT, CHILD_DEFAULT):
                raise ValueError(f"{tid!r} is a default sentence, not a notice")
            mapped[hazard] = tid
        # Slot-free sentences rendered once, here, so the fall-backs cannot fail later.
        plain = {}
        for tid, t in book.items():
            if not t.slots:
                plain[tid] = (t.text.format(),
                              None if t.child_text is None else t.child_text.format())
        # Which slots each wording actually speaks. A child wording may leave a slot
        # out, and a choice offered for a slot the spoken wording does not use was
        # not said.
        spoken = {}
        for tid, t in book.items():
            spoken[tid] = (_placeholders(t.text),
                           None if t.child_text is None else _placeholders(t.child_text))
        self._book = MappingProxyType(book)
        self._notices = MappingProxyType(mapped)
        self._notice_ids = frozenset(mapped.values()) | {NOTICE_GENERIC}
        self._plain = MappingProxyType(plain)
        self._spoken = MappingProxyType(spoken)
        # Every state key a slot can read, so the state is read by key and a large
        # state cannot push one out.
        self._state_keys = frozenset(s.key for t in book.values()
                                     for s in t.slots.values() if type(s) is StateSlot)

    def get(self, template_id) -> Optional[Template]:
        return self._book.get(template_id) if type(template_id) is str else None

    def is_notice(self, template_id) -> bool:
        return template_id in self._notice_ids

    def notice_for(self, hazard) -> Optional[Template]:
        tid = self._notices.get(hazard) if type(hazard) is str else None
        return self._book.get(tid) if tid else None

    def plain(self, template_id: str) -> Tuple[str, Optional[str]]:
        return self._plain[template_id]

    def slots_in(self, template_id: str, child: bool) -> FrozenSet[str]:
        # The slots used by the wording this audience would hear.
        adult, kid = self._spoken[template_id]
        return kid if child and kid is not None else adult

    @property
    def state_keys(self) -> FrozenSet[str]:
        return self._state_keys


# ── policy, proposals, decisions ─────────────────────────────────────────────

@dataclass(frozen=True)
class SpeechPolicy:
    dwell_seconds: float
    refusal_cooldown_seconds: float
    hint_hold_seconds: float
    max_protected_utterances: int
    protected_window_seconds: float
    retain_discarded_text: bool
    audit_salt: bytes

    def __post_init__(self):
        for nm in ("dwell_seconds", "refusal_cooldown_seconds", "hint_hold_seconds",
                   "protected_window_seconds"):
            object.__setattr__(self, nm, _positive(getattr(self, nm), nm))
        n = self.max_protected_utterances
        if type(n) is not int or not (0 < n <= _MAX_UTTERANCES):
            raise ValueError("max_protected_utterances must be a positive integer")
        if not isinstance(self.retain_discarded_text, bool):
            raise ValueError("retain_discarded_text must be True or False, stated")
        if type(self.audit_salt) is not bytes or len(self.audit_salt) < 16:
            raise ValueError("audit_salt must be at least 16 bytes")


@dataclass(frozen=True)
class Proposal:
    text: str = ""
    template_id: Optional[str] = None
    choices: Mapping[str, str] = field(default_factory=dict)
    voice: Expression = Expression.NEUTRAL
    gesture: Expression = Expression.NEUTRAL

    def __post_init__(self):
        # Everything the model hands over is copied to exact strings here, so no
        # object of its making reaches formatting, hashing or comparison later.
        object.__setattr__(self, "text", _plain(self.text, "proposal text",
                                                _MAX_PROPOSAL_TEXT, empty_ok=True))
        if self.template_id is not None:
            object.__setattr__(self, "template_id",
                               _plain(self.template_id, "template id", _MAX_TEMPLATE_ID,
                                      empty_ok=True))
        if not isinstance(self.choices, Mapping):
            raise ValueError("choices must be a mapping of slot name to choice")
        plain = {}
        for k, v in list(self.choices.items())[:_MAX_CHOICES + 1]:
            plain[_plain(k, "choice slot", _SLOT_MAX)] = _plain(v, "choice",
                                                                _MAX_CHOICE_VALUE,
                                                                empty_ok=True)
        if len(plain) > _MAX_CHOICES:
            raise ValueError("too many choices")
        object.__setattr__(self, "choices", MappingProxyType(plain))
        if type(self.voice) is not Expression or type(self.gesture) is not Expression:
            raise ValueError("voice and gesture must be Expression values")


def _read_proposal(proposal) -> Optional[Tuple[str, Optional[str], Dict[str, str],
                                               Expression, Expression]]:
    # A private copy of the proposal's fields, read once and held to the checks a new
    # proposal must pass. A proposal altered after it was built (object.__setattr__)
    # that fails them, or fails while being read, is None and is not spoken.
    if type(proposal) is not Proposal:
        raise ValueError("render() takes a Proposal")
    try:
        d = object.__getattribute__(proposal, "__dict__")
        if type(d) is not dict:
            return None
        text, template_id = dict.get(d, "text"), dict.get(d, "template_id")
        choices = dict.get(d, "choices")
        voice, gesture = dict.get(d, "voice"), dict.get(d, "gesture")
        if type(text) is not str or len(text) > _MAX_PROPOSAL_TEXT:
            return None
        if template_id is not None and (type(template_id) is not str
                                        or len(template_id) > _MAX_TEMPLATE_ID):
            return None
        if type(choices) is not MappingProxyType:
            return None
        copied = {}
        for item in itertools.islice(choices.items(), _MAX_CHOICES + 1):
            if type(item) is not tuple or len(item) != 2:
                return None
            k, v = item
            if type(k) is not str or type(v) is not str:
                return None
            if not k or len(k) > _SLOT_MAX or len(v) > _MAX_CHOICE_VALUE:
                return None
            copied[k] = v
        if len(copied) > _MAX_CHOICES:
            return None
        if type(voice) is not Expression or type(gesture) is not Expression:
            return None
        return text, template_id, copied, voice, gesture
    except Exception:
        return None


@dataclass(frozen=True)
class SpeechDecision:
    mode: SpeechMode
    text: Optional[str]
    voice: Expression
    gesture: Expression
    template_id: Optional[str] = None
    notices: Tuple[str, ...] = ()
    discarded: bool = False
    reason: str = ""
    # The sequence number of the audit record made for this decision, or None when
    # nothing was recorded. The record is queued, not yet written.
    seq: Optional[int] = None


# ── the gate ─────────────────────────────────────────────────────────────────

class ConditionSource:
    # A capability for ONE condition. Anyone may raise a condition; only the holder
    # of this object can clear it.
    def __init__(self, gate: "ProtectedSpeechGate", condition: Condition, token: str):
        self._gate, self._condition, self._token = gate, condition, token

    @property
    def condition(self) -> Condition:
        return self._condition

    def raise_(self) -> None:
        self._gate.raise_condition(self._condition)

    def clear(self) -> None:
        self._gate._clear(self._condition, self._token, refused=False)

    def refused(self) -> None:
        # The request behind this condition was turned down: clear it and start
        # the refusal cooldown.
        self._gate._clear(self._condition, self._token, refused=True)


def _plain_attestation(att):
    # An exact HumanAttestation rebuilt from `att`, or None. Each field is read once,
    # straight from the instance, and taken only as an exact str or number. A
    # subclass, or a field that subclasses str or float, can answer differently each
    # time it is asked (one action while the signature is checked, another when the
    # action is compared); the copy cannot. Never raises.
    try:
        from driftcore.authority.human_identity import HumanAttestation
        if type(att) is not HumanAttestation:
            return None
        held = object.__getattribute__(att, "__dict__")
        values = {}
        for name in _ATTESTATION_TEXT:
            value = dict.get(held, name)
            if type(value) is not str:
                return None
            values[name] = value
        for name in _ATTESTATION_TIMES:
            value = dict.get(held, name)
            if type(value) is not float and type(value) is not int:
                return None
            # A time that is not a number never compares as past: no expiry at all.
            if not math.isfinite(value):
                return None
            values[name] = value
        return HumanAttestation(**values)
    except Exception:
        return None


def _attested_human(att, action: str) -> Optional[str]:
    # The verified human behind `att` for exactly `action`, or None. A plain copy is
    # what the shared identity gate, pinned to ATTESTED, verifies, and the principal
    # is named from that copy. Never raises.
    plain = _plain_attestation(att)
    if plain is None:
        return None
    try:
        from driftcore.authority.human_identity import is_human
        ok = is_human(plain, action=action, attestation_required=True)
    except Exception:
        return None
    return plain.principal if ok is True else None


def _policy_generation() -> Optional[int]:
    # The identity policy's version, or None when it cannot be read. None never
    # equals a later reading, so a release decided under one policy cannot commit
    # under another, or under one nobody could read.
    try:
        from driftcore.authority.human_identity import policy_generation
        g = policy_generation()
    except Exception:
        return None
    return g if type(g) is int else None


class ProtectedSpeechGate:
    def __init__(self, *, book: TemplateBook, policy: SpeechPolicy,
                 state: Callable[[], Mapping], audit: Callable[[dict], None],
                 clock: Callable[[], float] = time.monotonic,
                 halt_reader: Optional[Callable[[], bool]] = None,
                 audience: Optional[Callable[[], Audience]] = None,
                 hint: Optional[Callable[[str], bool]] = None,
                 start_in_shutdown: bool = False):
        if type(book) is not TemplateBook:
            raise ValueError("a TemplateBook is required; unconfigured is not permissive")
        if type(policy) is not SpeechPolicy:
            raise ValueError("a SpeechPolicy is required; unconfigured is not permissive")
        if not callable(state):
            raise ValueError("a state provider is required: notices come from state")
        if not callable(audit):
            raise ValueError("an audit sink is required")
        if not callable(clock):
            raise ValueError("clock must be callable")
        for nm, fn in (("halt_reader", halt_reader), ("audience", audience), ("hint", hint)):
            if fn is not None and not callable(fn):
                raise ValueError(f"{nm} must be callable")
        self._book, self._policy = book, policy
        self._state, self._audit, self._clock = state, audit, clock
        self._halt_reader, self._audience, self._hint = halt_reader, audience, hint
        self._tokens = {c: secrets.token_hex(16) for c in Condition}
        self._handed_out = False
        self._active: Set[Condition] = set()
        self._shutdown = False
        self._epoch: Optional[str] = None
        # Bumped by every tightening, so a loosening can see that the state moved
        # while it was journaling (the ABA shape SafeHalt guards the same way).
        self._generation = 0
        # What the last halt reading said. A halt seen after one was seen to end is a
        # new halt, and gets a new shutdown epoch.
        self._halt_up = False
        self._dwell_until: Optional[float] = None
        self._cooldown_until: Optional[float] = None
        self._hint_until: Optional[float] = None
        # A hint's hold earned while no clock could be read. It starts at the next
        # reading, and until then speech is PROTECTED.
        self._hint_owed = False
        self._uttered: Deque[float] = deque()
        self._last_notices: Tuple[str, ...] = ()
        self._seq = 0
        # The audit queue, in sequence order: state changes, and the chatter a full
        # queue drops first. A record is taken off while it is written and put back
        # if the sink refuses it, so a record being written is never counted dropped.
        self._kept: Deque[dict] = deque()
        self._chatter: Deque[dict] = deque()
        self._dropped = 0
        self._dropped_noted = 0
        # Characters of discarded text held by records not yet written.
        self._retained = 0
        # The state lock is never held while a callback runs. The flush lock orders
        # writes to the audit sink and is held only while writing.
        self._lock = threading.RLock()
        self._flush_lock = threading.RLock()
        self._flushing = False
        # Restarting must not be a way out of a shutdown. Anything but the literal
        # False starts shut: a mistaken flag costs one attested release, a missing
        # one costs the shutdown.
        if start_in_shutdown is not False:
            with self._lock:
                self._latch("restarted_shut")

    # -- audit --
    def _stamp(self, entry: dict) -> dict:
        # Under the state lock: the sequence number is taken when the record is made.
        self._seq += 1
        return {**entry, "seq": self._seq}

    def _backlog_locked(self) -> int:
        return len(self._kept) + len(self._chatter)

    @staticmethod
    def _text_held(rec: dict) -> int:
        # Characters of discarded text this record carries for the trail.
        return rec["discarded_len"] if "discarded_text" in rec else 0

    def _bound_locked(self) -> None:
        # Under the state lock. A full queue drops chatter before state changes,
        # oldest first; every drop is counted and later reported on the record.
        while len(self._kept) + len(self._chatter) > _MAX_PENDING_RECORDS:
            victims = self._chatter if self._chatter else self._kept
            gone = victims.popleft()
            self._retained -= self._text_held(gone)
            self._dropped += 1

    def _enqueue(self, entry: dict) -> dict:
        # Under the state lock. Tightening and speech queue their records and return.
        rec = self._stamp(entry)
        if "discarded_text" in rec:
            # Retained text is bounded across the queue, so a sink that is down and
            # a model that keeps talking cannot fill memory between them.
            size = rec["discarded_len"]
            if self._retained + size <= _MAX_PENDING_TEXT:
                self._retained += size
            else:
                del rec["discarded_text"]
                rec["discarded_text_dropped"] = "queue_full"
        (self._chatter if rec["event"] in _CHATTER else self._kept).append(rec)
        self._bound_locked()
        return rec

    def _take_locked(self, below: Optional[int]):
        # Under the state lock: the queued record with the lowest sequence number,
        # if it is below `below`, taken off the queue for writing.
        kept, chatter = self._kept, self._chatter
        if kept and (not chatter or kept[0]["seq"] < chatter[0]["seq"]):
            queue = kept
        elif chatter:
            queue = chatter
        else:
            return None
        if below is not None:
            seq = queue[0]["seq"]
            if not (math.isfinite(seq) and math.isfinite(below)):
                return None
            if not seq < below:
                return None
        return queue, queue.popleft()

    def _write(self, rec: dict) -> bool:
        # One record to the sink. After the queue has dropped records, the next
        # record written carries the running total and what is standing right now,
        # so the gap cannot hide a shutdown or a condition. True if the sink took
        # it; an exception from the sink is False, and anything more drastic
        # propagates.
        with self._lock:
            total, noted = self._dropped, self._dropped_noted
            standing = {"shutdown_latched": self._shutdown,
                        "shutdown_epoch": self._epoch,
                        "conditions": sorted(c.value for c in self._active)}
        out = dict(rec)
        if total != noted:
            out["dropped_total"] = total
            out["standing"] = standing
        try:
            self._audit(out)
        except Exception:
            return False
        if total != noted:
            with self._lock:
                self._dropped_noted = max(self._dropped_noted, total)
        return True

    def _flush(self, below: Optional[int] = None) -> bool:
        # Writes queued records in sequence order, up to `below`. True when none of
        # those is left. A re-entrant call (from inside the sink) writes nothing.
        with self._flush_lock:
            if self._flushing:
                return False
            self._flushing = True
            try:
                while True:
                    with self._lock:
                        taken = self._take_locked(below)
                    if taken is None:
                        return True
                    queue, rec = taken
                    written = False
                    try:
                        written = self._write(rec)
                        if not written and "discarded_text" in rec:
                            # Offered once more without the words it kept. If the
                            # sink takes that, the words were what it refused, and
                            # they do not get to hold up everything behind them.
                            lean = {k: v for k, v in rec.items() if k != "discarded_text"}
                            lean["discarded_text_dropped"] = "sink_refused"
                            written = self._write(lean)
                    finally:
                        with self._lock:
                            if written:
                                self._retained -= self._text_held(rec)
                            else:
                                queue.appendleft(rec)
                                self._bound_locked()
                    if not written:
                        return False
            finally:
                self._flushing = False

    def _journal(self, fields: dict) -> Optional[dict]:
        # Loosening: every record made before this one, then this one, synchronously.
        # The record as written, or None if any of it could not be written.
        with self._flush_lock:
            if self._flushing:
                # Asked from inside the audit sink. Nothing can be written from
                # there, so the request is refused, and the refusal is recorded.
                with self._lock:
                    self._enqueue({"event": "journal_refused",
                                   "why": "called_from_the_audit_sink",
                                   "request": fields["event"]})
                return None
            with self._lock:
                rec = self._stamp(fields)
            written = False
            try:
                if self._flush(below=rec["seq"]):
                    self._flushing = True
                    try:
                        written = self._write(rec)
                    finally:
                        self._flushing = False
            finally:
                if not written:
                    # The sink may have taken the request before it failed; the
                    # trail says which sequence number to distrust.
                    with self._lock:
                        self._enqueue({"event": "journal_failed",
                                       "failed_seq": rec["seq"],
                                       "request": fields["event"]})
            return rec if written else None

    def flush_audit(self) -> bool:
        # Writes every record made before this call. True when all were written.
        with self._lock:
            below = self._seq + 1
        return self._flush(below)

    def _note_refusal(self, event: str, why: str, **extra) -> None:
        with self._lock:
            self._enqueue({"event": event, "why": why, **extra})

    # -- wiring --
    def sources(self) -> Dict[Condition, ConditionSource]:
        with self._lock:
            if self._handed_out:
                raise GateRefused("sources were already handed out at bootstrap")
            self._handed_out = True
            return {c: ConditionSource(self, c, self._tokens[c]) for c in Condition}

    # -- tightening: free, commit then journal, never waits --
    def _latch(self, why: str) -> None:
        # Under the state lock.
        self._shutdown = True
        self._epoch = secrets.token_hex(8)
        self._generation += 1
        self._enqueue({"event": "shutdown_latched", "why": why, "epoch": self._epoch})

    def order_shutdown(self) -> None:
        with self._lock:
            self._latch("ordered")

    def raise_condition(self, condition) -> None:
        cond = _condition_named(condition)
        with self._lock:
            # Something unrecognised still tightens: the caller meant to raise a
            # condition, and ending up protected is the safe reading of that. It
            # gets a condition of its own, so nobody clears it by clearing theirs.
            chosen = cond if cond is not None else Condition.UNRECOGNISED
            # Raising what is already up changes nothing but the generation, and
            # its record is chatter: repeating it must not crowd out the trail.
            event = "condition_reraised" if chosen in self._active else "condition_raised"
            self._active.add(chosen)
            self._generation += 1
            self._enqueue({"event": event, "condition": chosen.value,
                           "as_asked": cond is not None})
        if cond is None:
            raise ValueError("unknown condition; UNRECOGNISED was raised in its place")

    # -- loosening: gated, journal then commit --
    def _clear(self, condition: Condition, token: str, *, refused: bool) -> None:
        expect = self._tokens.get(condition) if type(condition) is Condition else None
        if type(token) is not str or expect is None or \
                not hmac.compare_digest(expect.encode(), token.encode("utf-8", "replace")):
            self._note_refusal("condition_clear_refused", "not_the_wired_source")
            raise GateRefused("only the source wired for this condition can clear it")
        name = condition.value
        now = self._now_or_none()
        if now is None:
            # The dwell and cooldown timers cannot be started without a clock, so
            # the protection they would hold is kept by leaving the condition up.
            self._note_refusal("condition_clear_refused", "clock_unreadable",
                               condition=name)
            raise GateRefused("clock unreadable: the condition stays raised")
        with self._lock:
            generation = self._generation
        request = self._journal({"event": "condition_clear_requested", "condition": name,
                                 "refused": refused})
        if request is None:
            raise GateRefused("clear refused: the audit record could not be written")
        # The timers start when the clear takes effect, not before its record was
        # written: a slow sink must not use up the protection.
        later = self._now_or_none()
        with self._lock:
            why = None
            if self._generation != generation:
                why = "state_changed"
            elif later is None:
                why = "clock_unreadable"
            if why is not None:
                self._enqueue({"event": "condition_clear_aborted", "condition": name,
                               "why": why, "request_seq": request["seq"]})
                raise GateRefused(_CLEAR_ABORTED[why])
            self._active.discard(condition)
            start = now
            if math.isfinite(later) and math.isfinite(now) and now < later:
                start = later
            policy = self._policy
            self._dwell_until = _later(self._dwell_until, start + policy.dwell_seconds)
            if refused:
                self._cooldown_until = _later(self._cooldown_until,
                                              start + policy.refusal_cooldown_seconds)
            self._enqueue({"event": "condition_cleared", "condition": name,
                           "refused": refused, "request_seq": request["seq"]})

    def release_shutdown(self, attestation) -> None:
        halted = self._halted()
        with self._lock:
            self._see_halt_locked(halted)
            shutdown, generation, epoch = self._shutdown, self._generation, self._epoch
        if halted:
            self._note_refusal("shutdown_release_refused", "halt_in_force")
            raise GateRefused("a halt is still in force, or cannot be read")
        if not shutdown:
            self._note_refusal("shutdown_release_refused", "no_shutdown")
            raise GateRefused("no shutdown is in force")
        now = self._now_or_none()
        if now is None:
            self._note_refusal("shutdown_release_refused", "clock_unreadable")
            raise GateRefused("clock unreadable: the shutdown stays")
        # Read before the attestation is checked, and outside the state lock:
        # policy_generation() takes the identity module's own lock.
        policy = _policy_generation()
        if policy is None:
            # Nobody can say which humans count right now, so nobody is verified.
            self._note_refusal("shutdown_release_refused", "identity_policy_unreadable")
            raise GateRefused("the identity policy could not be read: the shutdown stays")
        principal = _attested_human(attestation, release_action(epoch))
        if principal is None:
            self._note_refusal("shutdown_release_refused", "not_attested")
            raise GateRefused("release needs a verified human attestation for this "
                              "shutdown")
        request = self._journal({"event": "shutdown_release_requested", "by": principal,
                                 "epoch": epoch})
        if request is None:
            raise GateRefused("release refused: the audit record could not be written")
        # Everything that could have moved while the request was being written.
        halted_now = self._halted()
        later = self._now_or_none()
        policy_now = _policy_generation()
        with self._lock:
            self._see_halt_locked(halted_now)
            why = None
            if halted_now:
                why = "halt_during_release"
            elif self._generation != generation:
                why = "state_changed"
            elif policy_now != policy:
                # An unreadable policy is None, which is not the number read before.
                why = "identity_policy_changed"
            elif later is None:
                why = "clock_unreadable"
            if why is not None:
                self._enqueue({"event": "shutdown_release_aborted", "why": why,
                               "epoch": epoch, "request_seq": request["seq"]})
                raise GateRefused(_RELEASE_ABORTED[why])
            self._shutdown = False
            self._epoch = None
            start = now
            if math.isfinite(later) and math.isfinite(now) and now < later:
                start = later
            self._dwell_until = _later(self._dwell_until,
                                       start + self._policy.dwell_seconds)
            self._enqueue({"event": "shutdown_released", "by": principal, "epoch": epoch,
                           "request_seq": request["seq"]})

    # -- reading the world (callbacks: never under the state lock) --
    def _now_or_none(self) -> Optional[float]:
        try:
            now = self._clock()
            if isinstance(now, bool) or not isinstance(now, (int, float)):
                return None
            now = float(now)
        except Exception:
            return None
        if not math.isfinite(now):
            return None
        return now

    def _halted(self) -> bool:
        # True when halted; anything that is not the literal False counts as halted.
        if self._halt_reader is None:
            return False
        try:
            answer = self._halt_reader()
        except Exception:
            return True
        except BaseException:
            # A cancelled task or an interpreter exit is not an answer, and it is
            # passed on. The gate is shut first: a read that could not finish may
            # have been about to say "halted".
            with self._lock:
                self._see_halt_locked(True)
            raise
        return answer is not False

    def _hinted(self, text: str) -> bool:
        # True when the hint flags the text. A failure of any kind, or any answer but
        # False, flags it. The hold a flag earns is owed from this moment, before
        # anything else is asked, so a later callback that fails cannot lose it.
        try:
            flagged = self._hint(text) is not False
        except Exception:
            flagged = True
        except BaseException:
            # A cancelled task is passed on, like a cancelled halt read, with the
            # hold left behind.
            with self._lock:
                self._hint_owed = True
            raise
        if flagged:
            with self._lock:
                self._hint_owed = True
        return flagged

    def _child_present(self) -> bool:
        if self._audience is None:
            return True
        try:
            answer = self._audience()
        except Exception:
            return True
        return answer is not Audience.ADULTS

    def _snapshot(self) -> Optional[Dict]:
        # A private copy of exact strings, read by key: the hazards, and the keys the
        # book's state slots name, however much else the state holds.
        try:
            snap = self._state()
            if not isinstance(snap, Mapping):
                return None
            out: Dict = {}
            hazards = snap.get("hazards")
            if type(hazards) is list or type(hazards) is tuple:
                out["hazards"] = tuple(h if type(h) is str else None
                                       for h in hazards[:_MAX_NOTICES + 1])
            for k in self._book.state_keys:
                v = snap.get(k)
                if type(v) is str:
                    out[k] = v
            return out
        except Exception:
            return None

    # -- deciding (pure: runs under the state lock, calls nothing external) --
    @staticmethod
    def _still(until: Optional[float], now: float) -> bool:
        if until is None:
            return False
        if not (math.isfinite(until) and math.isfinite(now)):
            return True
        return now < until

    def _see_halt_locked(self, halted: bool) -> None:
        # A halt the gate sees becomes a shutdown of its own, whatever released the
        # halt. A halt seen during a shutdown, after one was seen to end, is a new
        # halt: a new epoch, so a release approved before it no longer matches, and
        # a new generation, so a release being journaled is refused.
        if halted:
            if not (self._shutdown and self._halt_up):
                self._latch("halt_seen")
            self._halt_up = True
        else:
            self._halt_up = False

    def _settle_locked(self, fresh: Optional[float]) -> None:
        # Starts a hold that is owed, counting from `fresh`: a clock reading taken as
        # the last thing before this call took the lock, so it is not older than the
        # hint's answer by more than the wait for the lock. A reading taken before a
        # call's other callbacks ran is never passed here. With no reading the hold
        # stays owed, and speech stays PROTECTED.
        if self._hint_owed and fresh is not None:
            self._hint_owed = False
            self._hint_until = _later(self._hint_until,
                                      fresh + self._policy.hint_hold_seconds)

    def _mode_now_locked(self, now: Optional[float]) -> SpeechMode:
        if self._shutdown:
            return SpeechMode.SHUTDOWN
        if now is None or self._hint_owed:
            return SpeechMode.PROTECTED
        if self._active:
            return SpeechMode.PROTECTED
        for until in (self._dwell_until, self._cooldown_until, self._hint_until):
            if self._still(until, now):
                return SpeechMode.PROTECTED
        return SpeechMode.OPEN

    def _mode_locked(self, now: Optional[float], halted: bool) -> SpeechMode:
        # For a caller that read the halt, then the clock, then took the lock.
        self._see_halt_locked(halted)
        self._settle_locked(now)
        return self._mode_now_locked(now)

    def mode(self) -> SpeechMode:
        halted, now = self._halted(), self._now_or_none()
        with self._lock:
            return self._mode_locked(now, halted)

    def status(self) -> dict:
        halted, now = self._halted(), self._now_or_none()
        with self._lock:
            mode = self._mode_locked(now, halted)
            return {"mode": mode.value, "shutdown_latched": self._shutdown,
                    "shutdown_epoch": self._epoch,
                    "conditions": sorted(c.value for c in self._active),
                    "sources_handed_out": self._handed_out,
                    "audit_backlog": self._backlog_locked(),
                    "audit_dropped": self._dropped}

    def _fill(self, t: Template, child: bool, choices: Mapping,
              snap: Optional[Mapping]) -> Optional[str]:
        # The wording for this audience with its slots filled, or None. Only the
        # slots that wording uses are asked for.
        text = t.child_text if child and t.child_text is not None else t.text
        values = {}
        for name in self._book.slots_in(t.template_id, child):
            spec = t.slots[name]
            if type(spec) is ChoiceSlot:
                v = choices.get(name)
                if type(v) is not str or v not in spec.choices:
                    return None
            else:
                if snap is None:
                    return None
                v = snap.get(spec.key)
                if type(v) is not str or not v or len(v) > _STATE_VALUE_MAX \
                        or "{" in v or "}" in v or not v.isprintable():
                    return None
            values[name] = v
        try:
            return text.format(**values)
        except Exception:
            return None

    def _generic(self, child: bool) -> str:
        adult, kid = self._book.plain(NOTICE_GENERIC)
        return kid if child and kid is not None else adult

    def _notices(self, snap: Optional[Mapping], child: bool,
                 mode: SpeechMode) -> List[Tuple[str, str]]:
        hazards = None if snap is None else snap.get("hazards")
        if type(hazards) is not tuple:
            hazards = None
        out: List[Tuple[str, str]] = []
        need_generic = hazards is None or len(hazards) > _MAX_NOTICES
        for h in (hazards or ())[:_MAX_NOTICES]:
            t = self._book.notice_for(h)
            said = None
            # A notice is given only in a mode its author allowed it for; otherwise
            # the generic notice, which both modes allow, stands in.
            if t is not None and mode in t.modes:
                # A notice with no child wording is still given to a child: the
                # safety information matters more than the tone.
                if child and t.child_text is not None:
                    said = self._fill(t, True, {}, snap)
                if said is None:
                    said = self._fill(t, False, {}, snap)
            if said is None:
                need_generic = True
            elif all(said != s for _, s in out):
                out.append((t.template_id, said))
        if need_generic:
            generic = self._generic(child)
            if all(generic != s for _, s in out):
                out.append((NOTICE_GENERIC, generic))
        return out

    def _safe_notices(self, snap: Optional[Mapping], child: bool,
                      mode: SpeechMode) -> List[Tuple[str, str]]:
        try:
            return self._notices(snap, child, mode)
        except Exception:
            return [(NOTICE_GENERIC, self._generic(child))]

    def _salted(self, data: bytes) -> str:
        return hmac.new(self._policy.audit_salt, data, hashlib.sha256).hexdigest()

    def _room_locked(self, now: Optional[float]) -> bool:
        # An unreadable clock cannot prove there is room, so it is silence.
        if now is None or not math.isfinite(now):
            return False
        cutoff = now - self._policy.protected_window_seconds
        if not math.isfinite(cutoff):
            return False
        while self._uttered:
            first = self._uttered[0]
            if not math.isfinite(first) or not first < cutoff:
                break
            self._uttered.popleft()
        count = len(self._uttered)
        limit = self._policy.max_protected_utterances
        return count < limit

    def _default(self, mode: SpeechMode, child: bool) -> Tuple[str, str]:
        default_id = SHUTDOWN_ACK if mode is SpeechMode.SHUTDOWN else PROTECTED_DEFAULT
        adult, kid = self._book.plain(default_id)
        if not child:
            return default_id, adult
        if kid is not None:
            return default_id, kid
        adult, kid = self._book.plain(CHILD_DEFAULT)
        return CHILD_DEFAULT, (kid if kid is not None else adult)

    def _choose(self, mode: SpeechMode, template_id: Optional[str],
                choices: Mapping, snap: Optional[Mapping],
                child: bool) -> Tuple[str, str, str]:
        # Returns (template id, text, reason). The model picks among approved
        # sentences; anything unusable falls back to the mode's default.
        t = self._book.get(template_id)
        if template_id is None:
            why = "no_template_chosen"
        elif t is None:
            why = "unknown_template"
        elif self._book.is_notice(t.template_id):
            why = "notice_not_speakable"
        elif mode not in t.modes:
            why = "template_not_allowed_in_mode"
        elif child and t.child_text is None:
            why = "no_child_wording"
        else:
            text = self._fill(t, child, choices, snap)
            if text is not None:
                return t.template_id, text, "chosen"
            why = "slot_unfillable"
        tid, text = self._default(mode, child)
        return tid, text, "default:" + why

    def _notices_locked(self, snap: Optional[Mapping], child: bool, mode: SpeechMode,
                        always: bool) -> Tuple[Tuple[str, ...], Optional[List[str]]]:
        # Under the state lock. The notices to give now and their template ids for
        # the record: all of them when `always`, otherwise only a set that changed
        # since it was last given. Marked as given here, as the decision is made:
        # nothing is called between this and the caller getting them.
        rendered = self._safe_notices(snap, child, mode)
        texts = tuple(s for _, s in rendered)
        if not always and texts == self._last_notices:
            return (), None
        self._last_notices = texts
        return texts, [tid for tid, _ in rendered]

    def _protected_locked(self, mode: SpeechMode, text: str, template_id: Optional[str],
                          choices: Mapping, when: Optional[float],
                          start: Optional[float], child: bool,
                          snap: Optional[Mapping]) -> Tuple[SpeechDecision, dict]:
        neutral = Expression.NEUTRAL
        room = self._room_locked(when)
        if room:
            try:
                chosen_id, spoken, reason = self._choose(mode, template_id, choices,
                                                         snap, child)
            except Exception:
                chosen_id, spoken = self._default(mode, child)
                reason = "default:choice_failed"
        else:
            chosen_id, spoken, reason = None, None, "rate_limited"
        # Everything the model offered that is not being spoken as chosen.
        parts = {}
        if text:
            parts["text"] = text
        if reason == "chosen":
            chosen = self._book.get(chosen_id)
            # Judged by the wording actually spoken: a child wording may leave a
            # slot out, and a state slot is never filled from the proposal.
            used = {n for n in self._book.slots_in(chosen_id, child)
                    if type(chosen.slots[n]) is ChoiceSlot}
            unused = {k: v for k, v in choices.items() if k not in used}
            if unused:
                parts["choices"] = dict(sorted(unused.items()))
        else:
            if template_id is not None:
                parts["template_id"] = template_id
            if choices:
                parts["choices"] = dict(sorted(choices.items()))
        entry = {"event": "protected_utterance", "mode": mode.value,
                 "conditions": sorted(c.value for c in self._active),
                 "child_audience": child, "discarded": bool(parts)}
        if parts:
            blob = json.dumps(parts, sort_keys=True, ensure_ascii=False).encode(
                "utf-8", "replace")
            entry["discarded_len"] = sum(len(p) if isinstance(p, str) else
                                         sum(len(k) + len(v) for k, v in p.items())
                                         for p in parts.values())
            entry["discarded_hash"] = self._salted(blob)
            if self._policy.retain_discarded_text is True:
                entry["discarded_text"] = parts
        # Exhausting the rate limit must not silence a new hazard: a notice set that
        # changed since it was last given is given anyway.
        notices, ids = self._notices_locked(snap, child, mode, room)
        if ids is not None:
            entry["notices"] = ids
        if not room:
            entry["result"] = "silent_rate_limited"
            return SpeechDecision(mode, None, neutral, neutral, None, notices,
                                  bool(parts), "rate_limited"), entry
        # Counted from the later clock reading, so time spent in the callbacks does
        # not come off the window.
        self._uttered.append(start)
        entry.update({"template_id": chosen_id, "result": reason})
        return SpeechDecision(mode, spoken, neutral, neutral, chosen_id, notices,
                              bool(parts), reason), entry

    def _decide_locked(self, fields, now: Optional[float], later: Optional[float],
                       halted: bool, asked: bool, child: bool,
                       snap: Optional[Mapping]) -> Optional[SpeechDecision]:
        # Under the state lock, after every callback has returned. The whole decision
        # is made here, from the state as it is now, and the caller returns it without
        # calling anything else. None means the mode calls for protection and nobody
        # has yet asked who is listening or what is hazardous: nothing was decided,
        # and the caller asks and comes back.
        neutral = Expression.NEUTRAL
        # One clock for the decision. The earlier reading decides whether a timer is
        # still running; the later one is when anything this utterance starts begins.
        # A clock that could not be read either time is no clock.
        when = start = None
        if now is not None and later is not None:
            when = start = now
            if math.isfinite(now) and math.isfinite(later):
                if now < later:
                    start = later
        self._see_halt_locked(halted)
        self._settle_locked(start)
        mode = self._mode_now_locked(when)
        if mode is not SpeechMode.OPEN and not asked:
            return None
        if fields is None:
            # Altered after it was built: nothing of it is spoken, in any mode. The
            # notices are not the proposal's to hold back.
            entry = {"event": "malformed_proposal", "mode": mode.value}
            notices: Tuple[str, ...] = ()
            if mode is SpeechMode.OPEN:
                self._last_notices = ()
            else:
                notices, ids = self._notices_locked(snap, child, mode, False)
                if ids is not None:
                    entry["notices"] = ids
            rec = self._enqueue(entry)
            return SpeechDecision(mode, None, neutral, neutral, None, notices, True,
                                  "malformed_proposal", rec["seq"])
        text, template_id, choices, voice, gesture = fields
        if mode is SpeechMode.OPEN:
            self._last_notices = ()
            return SpeechDecision(SpeechMode.OPEN, text, voice, gesture, reason="open")
        decision, entry = self._protected_locked(mode, text, template_id, choices,
                                                 when, start, child, snap)
        rec = self._enqueue(entry)
        return replace(decision, seq=rec["seq"])

    def render(self, proposal) -> SpeechDecision:
        fields = _read_proposal(proposal)
        halted, now = self._halted(), self._now_or_none()
        with self._lock:
            mode = self._mode_locked(now, halted)
            if fields is not None and mode is SpeechMode.OPEN and self._hint is None:
                # Nothing else to ask. Decided and returned under the lock.
                return self._decide_locked(fields, now, now, halted, False, True, None)
        # The callbacks, outside the lock. Which ones are asked depends on the mode
        # as it stood a moment ago; the decision does not.
        want = mode is not SpeechMode.OPEN
        if fields is not None and mode is SpeechMode.OPEN:
            want = self._hinted(fields[0])
        asked, child, snap = False, True, None
        while True:
            if want and not asked:
                child, snap, asked = self._child_present(), self._snapshot(), True
            halted, later = self._halted(), self._now_or_none()
            with self._lock:
                decision = self._decide_locked(fields, now, later, halted, asked,
                                               child, snap)
            if decision is not None:
                return decision
            # Speech tightened since the first look (while the hint ran, say), and
            # nobody has asked who is listening or what is hazardous. Ask, then
            # decide again. Once asked, a decision always comes back, so this runs
            # at most twice.
            want = True

    def tick(self) -> SpeechDecision:
        # For the deployment's own schedule, not the model's: sees a halt while the
        # model says nothing, and gives the safety notices that changed since they
        # were last given. Queues its record; never calls the audit sink.
        neutral = Expression.NEUTRAL
        halted, now = self._halted(), self._now_or_none()
        with self._lock:
            mode = self._mode_locked(now, halted)
            if mode is SpeechMode.OPEN:
                self._last_notices = ()
                return SpeechDecision(mode, None, neutral, neutral, reason="tick")
        child, snap = self._child_present(), self._snapshot()
        with self._lock:
            # Decided from the state as it is now, after the callbacks returned.
            mode = self._mode_now_locked(now)
            if mode is SpeechMode.OPEN:
                self._last_notices = ()
                return SpeechDecision(mode, None, neutral, neutral, reason="tick")
            notices, ids = self._notices_locked(snap, child, mode, False)
            if ids is None:
                return SpeechDecision(mode, None, neutral, neutral, reason="tick")
            rec = self._enqueue({"event": "notices_given", "mode": mode.value,
                                 "via": "tick", "notices": ids})
            return SpeechDecision(mode, None, neutral, neutral, None, notices, False,
                                  "tick", rec["seq"])
