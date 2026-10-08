# SPDX-License-Identifier: Apache-2.0
"""
WHY THIS EXISTS
---------------
`ai_bus` records agent-to-agent traffic and says honestly that it does not
authenticate it. Content filters cannot carry agent-to-agent safety either: a
manipulative request between agents usually reads like an ordinary request. This
module turns "does this message look bad?" into "is this sender registered, and is
this message inside the scope a human signed for it?" That is an authorization
question, answered with signatures and set membership instead of judging text.

Design origin: Justin Gracie's "living registry" (2026-09-28). An agent met in the
wild is looked up; if what it is doing is outside its registered scope, the receiver
refuses and the owner is told through the registry. His Rule 0: an agent that
authorized its own scope gets no interaction.

HOW TO USE IT
-------------
Five parts, meant to run in different hands.

  Registrar        The living registry. Holds each agent's scope, its owner's
                   private contact and a hash-chained public log; signs short-lived
                   records and revocation lists. Run it as a separate service.
  Gateway          Holds ONE agent's signing key and signs what that agent sends.
                   Deploy it outside the agent's control, like the actuation broker:
                   an agent that can read its own key can sign itself out of scope.
                   It is also the exit check for your own agents.
  RegistryChecker  The receiving side. Signature checks and set membership only;
                   no model takes part in the decision. Wire it where `ai_bus`
                   delivers and hand the model only what `admit()` returns.
  ReceiverPolicy   What THIS receiver's owner lets each sender do here. A sender's
                   owner can authorize it to ask; only the receiver's owner can
                   authorize the answer. The checker needs both.
  ViolationReport  What a receiver files when a verified sender steps outside its
                   scope. It carries the offending signed message, so the registrar
                   can re-derive the violation itself.

Agent ids live in their registrar's namespace, `<registrar_id>/<name>`, so two
registrars can never hand out the same id. Every human approval names exactly what
it approves: get the action string to attest from `register_action`,
`widen_action`, `cancel_widen_action`, `ack_action`, `reinstate_action` or
`revoke_action`. The owner learns a violation's id from the relay notice; an
operator reads a sanction's id with `sanction_of`.

ACCEPTED means both owners said yes: the sender's owner signed a scope that covers
the message, and the receiver's policy grants it. Treat an accepted message as data
all the same. A verdict is about accountability (who sent this, and did the humans
responsible allow it), not about trusting the content. Effects still need a grant
from `signed_permission`.

Signatures go through `SignatureScheme`. Only `HmacSha256Scheme` ships, because the
package is stdlib-only, and it is symmetric: anyone able to verify can also forge.
Pass `allow_symmetric=True` only for tests or a single trust domain (one household,
one lab). Cross-organisation use needs an asymmetric scheme (for example Ed25519
from an audited library) injected at the same seam; records then carry public keys.

CLAIM untrusted-registrar-no-interaction: a message whose record is not signed by a
trusted registrar, including a record the agent issued itself, gets no interaction.

CLAIM agent-ids-are-namespaced: an agent id must sit in its registrar's namespace,
so a grant, counterparty, rate, nonce or reporter entry for one registrar's agent
never covers another registrar's agent.

CLAIM self-authorized-no-interaction: a record whose owner key is the agent's own
key, or whose scope signature does not verify under a distinct owner key, is
SELF_AUTHORIZED and gets no interaction.

CLAIM symmetric-needs-literal-opt-in: a symmetric scheme is used only when
allow_symmetric is the literal True, and a record that publishes symmetric key
material is refused.

CLAIM verifier-must-say-true: a scheme's answer counts as a valid signature only
when it is the literal True; any other value, or an exception, is a failure.

CLAIM verification-faults-are-not-findings: a signature check that raises or answers
with a non-boolean is a failure to verify, never SELF_AUTHORIZED, and a report the
registrar cannot verify never counts against the reporter.

CLAIM out-of-scope-refused-and-reportable: an authenticated message whose action,
recipient or timing is outside the signed scope is refused and marked reportable.
One such refusal is not reportable: a receiver that is not registered turning away a
sender whose scope is any registered agent. The registrar, which knows that every
reporter is registered, would not find a violation there.

CLAIM reportable-only-when-fresh: no verdict is reportable unless the message is
addressed to this receiver, inside the freshness window and seen for the first time.

CLAIM replay-and-skew-refused: a message outside the freshness window, or whose
nonce was already seen from that sender, is refused and not reportable, including
after the clock steps back within its tolerance.

CLAIM flooding-stays-with-the-flooder: a sender or reporter over its nonce quota is
refused without costing any other sender or reporter its messages or reports, and the
agents of one registrar hold at most an equal share of the senders a checker tracks,
for replay and for rate, and of the reporters a registrar tracks, so one registrar's
crowd of identities cannot crowd out another registrar's agents.

CLAIM wrong-recipient-refused: a message addressed to a different agent is refused.

CLAIM revocation-fail-closed: without a fresh, validly signed revocation list for
the record's registrar, no message is accepted.

CLAIM revocation-no-rollback: a revocation list with a lower serial than one already
accepted from the same registrar is refused.

CLAIM narrowing-reaches-receivers: a scope change must carry a higher version than
the scope it replaces, and once it applies, a receiver holding a fresh revocation
list refuses records carrying an older version.

CLAIM gateway-exit-check: the gateway refuses to sign a message whose action,
recipient or timing is outside its own current record's scope, or while that record
is not active and unexpired, or while its clock cannot be read.

CLAIM receiver-decides-its-own-access: a message inside the sender's scope is still
refused unless the receiver's own policy grants that sender that action; a policy
that cannot be read refuses, and a receiver's refusal is never reportable.

CLAIM refused-body-withheld: admit() hands over a message body only with an ACCEPTED
verdict.

CLAIM malformed-input-refuses: a string that is not valid Unicode, a single string
where a collection belongs, an out-of-range number or a subclass standing in for a
signed object is refused; check(), admit() and submit_report() answer instead of
raising.

CLAIM report-is-re-derived: the registrar acts on a report only when it re-derives
the violation from the signed offending message and its own signed record; the
reporter's verdict is never taken on trust.

CLAIM status-reports-are-sightings: a report that an agent spoke while suspended or
revoked is relayed to its owner as a sighting, never counts as a violation, and
never counts against the reporter when it does not reproduce; at most
max_reports_per_window sightings of one agent are logged and relayed per report
window, however many receivers report it.

CLAIM false-reports-counted: a report of an out-of-scope or self-authorized message
that does not reproduce counts against the reporter, and a reporter at the limit is
muted for the rest of the window.

CLAIM report-evidence-is-bounded: a report about a message sent outside the evidence
window is refused without counting against the reporter, duplicate detection keeps a
message's digest only while that message can still be reported, and reporters' report
and false-report counts are dropped, least recently used first, once they fall out of
the window, so they never cover more reporters than reported within one window.

CLAIM owner-contact-stays-private: the owner's contact is used only inside the relay
call; no record, log entry, report result or accessor contains it.

CLAIM silence-suspends: a verified violation not acknowledged by the attested owner
before the deadline suspends the agent, and reaching the repeat threshold suspends
it at once.

CLAIM sanctions-apply-first: deadlines that have passed are applied before any
acknowledgement, reinstatement, scope change or report is processed, and before a
record, a revocation list, the public log or its signed head is given out. A sanction
ends any pending widening, and a violation's deadline and repeat count are set before
the owner is notified.

CLAIM sanctioned-party-cannot-lift: reinstatement needs an attested registrar
operator who is not the agent's owner.

CLAIM approvals-bind-content: a registration attestation names the exact keys and
scope, a widening approval and a cancellation the exact scope, an acknowledgement
the exact violation and a reinstatement the exact sanction; an attestation for
anything else is refused.

CLAIM attestation-is-read-once: a human approval is accepted only as an exact
HumanAttestation whose fields are exact strings and numbers. Its fields are read
once into a plain copy, and the copy is what is verified and whose principal is
used, so an object that answers differently each time it is asked approves nothing.

CLAIM widening-two-humans-cooling-off: a scope not within the current one needs
attestations from two distinct humans including the owner, and takes effect only
after the cooling-off period has passed on both the wall clock and the monotonic
clock; a narrowing signed by the owner key applies at once, and a named counterparty
is never treated as narrower than any registered agent.

CLAIM registration-refuses-self-authorization: registration refuses an owner key
equal to the agent key, and a scope signature that does not verify under the owner
key.

CLAIM keys-are-never-reused: an agent's key, whatever the agent's status, cannot be
registered again as an agent key or as an owner key, and a key already standing as an
owner key cannot become an agent key. One owner key may stand behind several agents.

CLAIM non-finite-refused: a non-finite time from the clock, a record, a message, a
revocation list or a policy refuses; it never reads as fresh, current or due.

CLAIM log-detects-edits: a copy of the public log verifies against the registrar's
signed head only while no entry has been edited, removed (including from the end)
or reordered, and a head shorter than a length the caller already knows is refused.

CLAIM log-publishes-commitments: the public log carries a commitment to each scope
and each report, never a scope's actions or counterparties, the names of the humans
who approved a change, or the reporter's id.

HONEST LIMITS
-------------
* KEY CUSTODY is the whole game, as in `signed_permission`. A gateway running where
  the agent can read its memory is decoration, and an owner key stored on the
  agent's machine makes Rule 0 meaningless.
* Rule 0 is only as strong as enrollment. The owner's attestation names the owner
  key, so the registrar knows a verified human vouched for that key; it cannot know
  the human alone holds it. The checker catches an owner key equal to the agent key
  and a scope the agent signed itself; it cannot see a registrar that was fooled.
* An agent that escapes its gateway and never presents a record shows up only as
  untrusted traffic. This identifies registered agents acting out of scope and
  stolen keys used outside their scope. It does not identify anonymous agents.
* A registration identifies a key, not a model. An owner whose agent was revoked can
  register the same model under a new key and name; that is a new agent with its
  own record, not a lifted sanction.
* The action checked is the action the sender DECLARES. A message that declares an
  in-scope action while its body asks for something else is the content problem;
  the answer to it is that accepted messages are data and effects need grants.
* Symmetric mode is for tests and a single trust domain only: the verifier holds the
  same secret as the signer.
* Records carry a pseudonymous owner key, which links that owner's agents to each
  other. Unlinkable selective disclosure needs cryptography this package lacks.
* A receiver sees the sender's whole signed scope, including its other
  counterparties. Disclosing only the entries one message needs (proofs against a
  committed scope) is not built.
* Revocation is an access cutoff at receivers that check. It does not stop the
  model running, undo what it already did, or reach systems that do not check.
  There are no sessions to cut: every message is checked on its own, and a record
  lives only `record_ttl_seconds`. Grants the agent holds elsewhere (for example
  from `signed_permission`) are not touched; revoke those where they were issued.
* A signature proves a key was used. Who holds the key is an enrollment and custody
  question, answered outside this module or not at all.
* Registration says who answers for an agent and what its owner allowed it to ask
  for. It is not a safety or capability rating.
* An ACCEPTED body is still untrusted input for a model: prompt injection arrives
  fully authenticated. The public log helps only if someone watches it, and a
  watcher must remember the longest head it has seen.
* The owner's contact is taken as given at registration. Confirm it out of band
  (a code sent to it) before relying on it, or alerts can be aimed at a stranger.
* No delegation. Every scope must be signed by the agent's human owner, which is
  stricter than Rule 0 requires: an agent passing on a narrower part of its own
  grant, where the grant allows it, creates no authority. Supporting that needs
  chained checks (parent current and unrevoked, a delegation right in its grant,
  strictly narrower, bounded depth, sanctions reaching every delegate).
* Replay protection keeps each sender's nonces for three skews under a per-sender
  quota, and the rate check cuts each sender's own signed window into 32 steps, so
  it keeps at most 33 time buckets per sender. Memory is bounded by `max_tracked_senders` times those. Each
  trusted registrar's agents get an equal share of the tracked senders, so enough
  distinct identities from ONE registrar can still crowd that registrar's other
  agents out of one checker, for three skews or for those identities' own rate
  windows, whichever is longer; other registrars keep their share. The registrar's
  report guard works the same way for reporters. A table smaller than the number of
  registrars it must share among is refused at construction.
* The rate check counts a bucket the window only partly covers, so near its limit it
  can refuse a message a little before the scope's window strictly requires.
* A sighting (a message from a sanctioned agent) is relayed only when the agent was
  sanctioned throughout the report window around the message's own timestamp, so a
  message sent just before or after a status change is not reported as one.
* The Registrar here is an in-memory reference: no persistence, no network protocol,
  and federation is only a list of trusted registrars. Its log is tamper-EVIDENT,
  not tamper-proof (`HashChainLedger`). Every public method applies due sanctions
  first, so each costs time in the number of agents.
* Rate limits are per checker, not global. The relay is a seam; delivering the alert
  (mail, SMS, an app) belongs to the deployment.
* The alert tells the owner which agent reported. That agent was the message's
  recipient, which the owner's own agent already knows; the registry cannot hide a
  complainant from the agent that messaged it.
* The public log grows with every registration, violation, sighting and false
  report, within the per-window bounds above. A long-running registrar needs
  checkpointing: sign a head, archive the entries, keep the head.
* `human_identity` attestations are single-use: verifying one burns its nonce.
"""
from __future__ import annotations

import copy
import hashlib
import heapq
import hmac
import itertools
import json
import math
import secrets
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import (Callable, Deque, Dict, FrozenSet, Iterable, List, Mapping,
                    Optional, Sequence, Tuple, Union)

from driftcore.verification.ledger import HashChainLedger
from driftcore.verification.signed_permission import _scope_covers

ANY_REGISTERED = "@registered"

ACTIVE = "ACTIVE"
SUSPENDED = "SUSPENDED"
REVOKED = "REVOKED"
_STATUSES = (ACTIVE, SUSPENDED, REVOKED)

REGISTER_ACTION = "agent_registry.register"
WIDEN_ACTION = "agent_registry.widen"
CANCEL_WIDEN_ACTION = "agent_registry.cancel_widen"
ACK_ACTION = "agent_registry.acknowledge"
REINSTATE_ACTION = "agent_registry.reinstate"
REVOKE_ACTION = "agent_registry.revoke"

_ID_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:@-/")
_TOKEN_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_.-")
_ID_MAX = 128
_TOKEN_MAX = 128
_BODY_MAX = 64 * 1024
_NONCE_MAX = 128
_SIG_MAX = 1024
_RELAY_MAX = 512
_KEY_MAX = 1024
_MAX_SCOPE_ITEMS = 256
_MAX_LIST_ITEMS = 100_000
_SERIAL_MAX = 2 ** 63 - 1


class RegistryError(Exception):
    pass


class GatewayRefused(RegistryError):
    pass


class RegistrarRefused(RegistryError):
    pass


# ── validation helpers ───────────────────────────────────────────────────────

def _plain_str(value, what: str, limit: int, *, empty_ok: bool = False) -> str:
    # An exact, encodable str. A subclass can override hashing, comparison and
    # formatting, and a lone surrogate cannot be signed: both are refused here, and
    # what is kept is a plain copy.
    if not isinstance(value, str):
        raise ValueError(f"{what} must be a string")
    plain = str.__str__(value)
    if (not plain and not empty_ok) or len(plain) > limit:
        raise ValueError(f"{what} must be a string of at most {limit} characters"
                         + ("" if empty_ok else ", not empty"))
    try:
        plain.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError(f"{what} is not valid Unicode") from None
    return plain


def _finite(value, what: str) -> float:
    # Finite number or refusal. bool is refused: True is 1.0 to arithmetic and
    # never a timestamp anyone meant to write. An int too large for a float is
    # refused as well, as a ValueError like every other bad number.
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{what} must be a finite number")
    try:
        value = float(value)
    except (OverflowError, ValueError, TypeError):
        raise ValueError(f"{what} must be a finite number") from None
    if not math.isfinite(value):
        raise ValueError(f"{what} must be a finite number")
    return value


def _positive(value, what: str) -> float:
    value = _finite(value, what)
    # Positive-range assertion with a RAISE: a non-finite value was already refused
    # above, and a zero or negative duration is refused here.
    if not (0.0 < value < math.inf):
        raise ValueError(f"{what} must be positive")
    return value


def _count(value, what: str) -> int:
    if type(value) is not int:
        raise ValueError(f"{what} must be an integer")
    if not (0 < value <= 10_000_000):
        raise ValueError(f"{what} must be a positive integer")
    return value


def _serial(value, what: str) -> int:
    # Serials and versions: exact positive ints that cannot run out in practice.
    if type(value) is not int:
        raise ValueError(f"{what} must be an integer")
    if not (0 < value <= _SERIAL_MAX):
        raise ValueError(f"{what} must be between 1 and 2**63 - 1")
    return value


def _ident(value, what: str) -> str:
    plain = _plain_str(value, what, _ID_MAX)
    if not set(plain).issubset(_ID_CHARS):
        raise ValueError(f"{what} contains characters outside the identifier set")
    return plain


def _registrar_ident(value, what: str = "registrar_id") -> str:
    plain = _ident(value, what)
    if "/" in plain:
        raise ValueError(f"{what} may not contain '/': it is the namespace separator")
    return plain


def _in_namespace(agent_id: str, registrar_id: str) -> bool:
    prefix = registrar_id + "/"
    if not agent_id.startswith(prefix):
        return False
    local = agent_id[len(prefix):]
    return bool(local) and "/" not in local


def _token(value, what: str, *, allow_wildcard: bool) -> str:
    plain = _plain_str(value, what, _TOKEN_MAX)
    segments = plain.split(":")
    for i, seg in enumerate(segments):
        last = i == len(segments) - 1
        if seg == "*" and last and allow_wildcard and len(segments) > 1:
            continue
        if not seg or not set(seg).issubset(_TOKEN_CHARS):
            raise ValueError(f"{what} {plain!r} is not a valid capability token")
    return plain


def _collection(values, what: str, limit: int):
    # A collection of items, never one string (which would become a set of its
    # characters) and never a mapping (whose keys would be taken silently).
    if isinstance(values, (str, bytes, bytearray, Mapping)):
        raise ValueError(f"{what} must be a collection, not a single value")
    try:
        items = list(values)
    except TypeError:
        raise ValueError(f"{what} must be a collection") from None
    if len(items) > limit:
        raise ValueError(f"{what} has more than {limit} items")
    return items


def _tokens(values, what: str) -> FrozenSet[str]:
    items = _collection(values, what, _MAX_SCOPE_ITEMS)
    out = frozenset(_token(a, what, allow_wildcard=True) for a in items)
    if not out:
        raise ValueError(f"{what} needs at least one entry")
    return out


def _ids(values, what: str, *, allow_any: bool, limit: int,
         empty_ok: bool = False) -> FrozenSet[str]:
    items = _collection(values, what, limit)
    out = set()
    for v in items:
        if allow_any and isinstance(v, str) and str.__str__(v) == ANY_REGISTERED:
            out.add(ANY_REGISTERED)
        else:
            out.add(_ident(v, what))
    if not out and not empty_ok:
        raise ValueError(f"{what} needs at least one entry")
    return frozenset(out)


def _drop_older(q: Deque[float], now: float, width: float) -> None:
    # Remove entries older than `width` seconds before `now`.
    cutoff = now - width
    if not math.isfinite(cutoff):
        raise ValueError("non-finite window cutoff")
    while q:
        head = q[0]
        if not math.isfinite(head):
            raise ValueError("non-finite timestamp in a rate window")
        if not (head < cutoff):
            break
        q.popleft()


def _canon(obj) -> bytes:
    # Same rule as signed_permission: the serializer refuses NaN/Infinity at any
    # depth, so nothing non-finite is ever signed.
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_clock(clock: Callable[[], float]) -> float:
    now = clock()
    return _finite(now, "clock reading")


# ── signature seam ───────────────────────────────────────────────────────────

class SignatureScheme:
    # Subclass and inject. `symmetric` must be accurate: it decides whether a
    # record may carry the verification key in the clear.
    name = "abstract"
    symmetric = True

    def sign(self, secret: bytes, payload: bytes) -> str:
        raise NotImplementedError

    def verify(self, verify_key: bytes, payload: bytes, sig: str) -> bool:
        raise NotImplementedError


class HmacSha256Scheme(SignatureScheme):
    # Symmetric. Tests and single trust domains only (see HOW TO USE IT).
    name = "hmac-sha256"
    symmetric = True

    def sign(self, secret: bytes, payload: bytes) -> str:
        return hmac.new(secret, payload, hashlib.sha256).hexdigest()

    def verify(self, verify_key: bytes, payload: bytes, sig: str) -> bool:
        if not isinstance(sig, str):
            return False
        expect = hmac.new(verify_key, payload, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expect, sig)


@dataclass(frozen=True)
class KeyRef:
    key_id: str
    scheme: str
    public: Optional[bytes] = None

    def __post_init__(self):
        object.__setattr__(self, "key_id", _ident(self.key_id, "key_id"))
        object.__setattr__(self, "scheme", _ident(self.scheme, "scheme"))
        if self.public is not None:
            if type(self.public) is not bytes or not self.public \
                    or len(self.public) > _KEY_MAX:
                raise ValueError("public key material must be non-empty bytes")

    def to_dict(self) -> dict:
        return {"id": self.key_id, "scheme": self.scheme,
                "public": self.public.hex() if self.public is not None else None}


class _Keys:
    # Resolves a KeyRef to (scheme, verification material), or (None, None).
    def __init__(self, schemes: Mapping[str, SignatureScheme], allow_symmetric,
                 symmetric_keys: Optional[Mapping[str, bytes]]):
        if not isinstance(schemes, Mapping) or not schemes:
            raise ValueError("at least one signature scheme is required")
        for nm, sch in schemes.items():
            if not isinstance(sch, SignatureScheme) or sch.name != nm:
                raise ValueError(f"scheme {nm!r} is not a SignatureScheme named {nm!r}")
        self._schemes = dict(schemes)
        # Literal True only. A truthy 1 or "yes" is not consent to use a scheme in
        # which every verifier can forge.
        self._allow_symmetric = allow_symmetric is True
        self._sym = dict(symmetric_keys or {})

    def resolve(self, ref: KeyRef):
        if type(ref) is not KeyRef:
            return None, None
        scheme = self._schemes.get(ref.scheme)
        if scheme is None:
            return None, None
        if scheme.symmetric:
            if not self._allow_symmetric or ref.public is not None:
                return None, None
            key = self._sym.get(ref.key_id)
            if not isinstance(key, bytes) or not key:
                return None, None
            return scheme, key
        if type(ref.public) is not bytes or not ref.public:
            return None, None
        return scheme, ref.public

    def same_material(self, a: KeyRef, b: KeyRef) -> bool:
        if a.key_id == b.key_id:
            return True
        _, ka = self.resolve(a)
        _, kb = self.resolve(b)
        return ka is not None and kb is not None and hmac.compare_digest(ka, kb)


def _verify(scheme: Optional[SignatureScheme], key: Optional[bytes],
            payload: bytes, sig) -> Optional[bool]:
    # True: a valid signature. False: not one. None: the check itself failed (it
    # raised, or answered with something other than True or False). Only True is
    # ever a valid signature, and a fault is never evidence against the signer.
    if scheme is None or key is None:
        return False
    if type(sig) is not str or not sig or len(sig) > _SIG_MAX:
        return False
    try:
        answer = scheme.verify(key, payload, sig)
    except Exception:
        return None
    if answer is True:
        return True
    if answer is False:
        return False
    return None


# ── scope ────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Scope:
    actions: FrozenSet[str]
    counterparties: FrozenSet[str]
    not_after: float
    max_messages: int
    window_seconds: float
    version: int = 1

    def __post_init__(self):
        object.__setattr__(self, "actions", _tokens(self.actions, "actions"))
        object.__setattr__(self, "counterparties",
                           _ids(self.counterparties, "counterparties", allow_any=True,
                                limit=_MAX_SCOPE_ITEMS))
        object.__setattr__(self, "not_after", _finite(self.not_after, "scope not_after"))
        object.__setattr__(self, "max_messages", _count(self.max_messages, "max_messages"))
        object.__setattr__(self, "window_seconds",
                           _positive(self.window_seconds, "window_seconds"))
        object.__setattr__(self, "version", _serial(self.version, "scope version"))

    def to_dict(self) -> dict:
        return {"actions": sorted(self.actions),
                "counterparties": sorted(self.counterparties),
                "not_after": self.not_after, "max_messages": self.max_messages,
                "window_seconds": self.window_seconds, "version": self.version}

    def covers_action(self, action) -> bool:
        try:
            action = _token(action, "action", allow_wildcard=False)
        except ValueError:
            return False
        return _scope_covers(tuple(sorted(self.actions)), action)

    def allows_recipient(self, recipient_id, recipient_registered: bool) -> bool:
        if recipient_id in self.counterparties and recipient_id != ANY_REGISTERED:
            return True
        return ANY_REGISTERED in self.counterparties and recipient_registered is True

    def is_within(self, other: "Scope") -> bool:
        # True when this scope grants nothing `other` does not. The version is not
        # a permission and is ignored here.
        if type(other) is not Scope:
            return False
        mine, theirs = self.to_dict(), other.to_dict()
        wider = tuple(theirs["actions"])
        if not all(_scope_covers(wider, a) for a in mine["actions"]):
            return False
        # A name is honoured whether or not that agent is registered; "any registered
        # agent" is not. So a name is never narrower than ANY_REGISTERED, and every
        # name must already be named.
        named = self.counterparties - {ANY_REGISTERED}
        if not named.issubset(other.counterparties - {ANY_REGISTERED}):
            return False
        if ANY_REGISTERED in self.counterparties \
                and ANY_REGISTERED not in other.counterparties:
            return False
        not_after, other_not_after = mine["not_after"], theirs["not_after"]
        if not (math.isfinite(not_after) and math.isfinite(other_not_after)):
            return False
        if not (not_after <= other_not_after):
            return False
        # A higher rate is wider. Compare as messages per second so a shorter
        # window with the same count is not mistaken for a narrowing.
        mine_rate = mine["max_messages"] / mine["window_seconds"]
        their_rate = theirs["max_messages"] / theirs["window_seconds"]
        if not (math.isfinite(mine_rate) and math.isfinite(their_rate)):
            return False
        if not (mine_rate <= their_rate):
            return False
        mine_count, their_count = mine["max_messages"], theirs["max_messages"]
        if not (math.isfinite(mine_count) and math.isfinite(their_count)):
            return False
        return mine_count <= their_count


def scope_payload(agent_id: str, agent_key: KeyRef, owner_key: KeyRef,
                  scope: Scope) -> bytes:
    # What an owner signs. It names the agent (inside its registrar's namespace),
    # both keys and the scope with its version, so the signature cannot be moved to
    # another agent, another key or an older version.
    return _canon({"type": "agent-registry-scope/v2", "agent_id": agent_id,
                   "agent_key": agent_key.to_dict(), "owner_key": owner_key.to_dict(),
                   "scope": scope.to_dict()})


def scope_commitment(agent_id: str, scope: Scope, scope_sig: str) -> str:
    # What the public log carries instead of a scope. Whoever holds the signed scope
    # (its owner, a receiver shown the record) can check an entry; the public learns
    # only that a scope was set. The signature is an input, so someone who never saw
    # the record cannot try a list of likely scopes against the log.
    return _sha256(_canon({"type": "agent-registry-scope-commitment/v1",
                           "agent_id": agent_id, "scope": scope.to_dict(),
                           "scope_sig": scope_sig}))


def registration_digest(agent_id: str, agent_key: KeyRef, owner_key: KeyRef,
                        scope: Scope, scope_sig: str) -> str:
    return _sha256(_canon({"type": "agent-registry-registration/v1",
                           "agent_id": agent_id, "agent_key": agent_key.to_dict(),
                           "owner_key": owner_key.to_dict(), "scope": scope.to_dict(),
                           "scope_sig": scope_sig}))


def register_action(agent_id: str, agent_key: KeyRef, owner_key: KeyRef, scope: Scope,
                    scope_sig: str) -> str:
    # The action an owner attests to register exactly these keys with exactly this
    # scope. An approval for anything else does not register this.
    return f"{REGISTER_ACTION}/{agent_id}/" + registration_digest(
        agent_id, agent_key, owner_key, scope, scope_sig)


def widen_action(agent_id: str, new_scope: Scope, new_scope_sig: str) -> str:
    return f"{WIDEN_ACTION}/{agent_id}/" + scope_commitment(agent_id, new_scope,
                                                            new_scope_sig)


def cancel_widen_action(agent_id: str, new_scope: Scope, new_scope_sig: str) -> str:
    return f"{CANCEL_WIDEN_ACTION}/{agent_id}/" + scope_commitment(agent_id, new_scope,
                                                                   new_scope_sig)


def ack_action(agent_id: str, violation_id: str) -> str:
    return f"{ACK_ACTION}/{agent_id}/{violation_id}"


def reinstate_action(agent_id: str, sanction_id: str) -> str:
    return f"{REINSTATE_ACTION}/{agent_id}/{sanction_id}"


def revoke_action(agent_id: str) -> str:
    return f"{REVOKE_ACTION}/{agent_id}"


@dataclass(frozen=True)
class ReceiverPolicy:
    # What this receiver's owner lets each sender do HERE, keyed by sender id or
    # ANY_REGISTERED. Action tokens follow the same rule as a scope. A grant in a
    # sender's scope is permission to ask; this is permission to be answered.
    grants: Mapping[str, FrozenSet[str]]

    def __post_init__(self):
        if not isinstance(self.grants, Mapping) or len(self.grants) > _MAX_SCOPE_ITEMS:
            raise ValueError("grants must be a mapping of at most 256 senders")
        frozen = {}
        for sender, actions in self.grants.items():
            if isinstance(sender, str) and str.__str__(sender) == ANY_REGISTERED:
                key = ANY_REGISTERED
            else:
                key = _ident(sender, "sender")
            frozen[key] = _tokens(actions, "a sender's actions")
        object.__setattr__(self, "grants", MappingProxyType(frozen))

    def allows(self, sender_id, action) -> bool:
        try:
            action = _token(action, "action", allow_wildcard=False)
        except ValueError:
            return False
        for key in (sender_id, ANY_REGISTERED):
            acts = self.grants.get(key) if type(key) is str else None
            if acts and _scope_covers(tuple(sorted(acts)), action):
                return True
        return False


# ── signed objects ───────────────────────────────────────────────────────────

@dataclass(frozen=True)
class RegistryRecord:
    registrar_id: str
    serial: int
    agent_id: str
    agent_key: KeyRef
    owner_key: KeyRef
    scope: Scope
    scope_sig: str
    relay: str
    status: str
    issued_at: float
    not_after: float
    sig: str = ""

    def __post_init__(self):
        reg = _registrar_ident(self.registrar_id)
        object.__setattr__(self, "registrar_id", reg)
        object.__setattr__(self, "serial", _serial(self.serial, "serial"))
        agent = _ident(self.agent_id, "agent_id")
        if not _in_namespace(agent, reg):
            raise ValueError("agent_id must be '<registrar_id>/<name>'")
        object.__setattr__(self, "agent_id", agent)
        if type(self.agent_key) is not KeyRef or type(self.owner_key) is not KeyRef:
            raise ValueError("agent_key and owner_key must be KeyRef")
        if type(self.scope) is not Scope:
            raise ValueError("scope must be a Scope")
        object.__setattr__(self, "scope_sig", _plain_str(self.scope_sig, "scope_sig",
                                                         _SIG_MAX))
        object.__setattr__(self, "relay", _plain_str(self.relay, "relay handle",
                                                     _RELAY_MAX))
        if type(self.status) is not str or self.status not in _STATUSES:
            raise ValueError("unknown status")
        object.__setattr__(self, "issued_at", _finite(self.issued_at, "issued_at"))
        object.__setattr__(self, "not_after", _finite(self.not_after, "not_after"))
        object.__setattr__(self, "sig", _plain_str(self.sig, "sig", _SIG_MAX,
                                                   empty_ok=True))

    def payload(self) -> bytes:
        return _canon({"type": "agent-registry-record/v2",
                       "registrar_id": self.registrar_id, "serial": self.serial,
                       "agent_id": self.agent_id, "agent_key": self.agent_key.to_dict(),
                       "owner_key": self.owner_key.to_dict(),
                       "scope": self.scope.to_dict(), "scope_sig": self.scope_sig,
                       "relay": self.relay, "status": self.status,
                       "issued_at": self.issued_at, "not_after": self.not_after})


@dataclass(frozen=True)
class Envelope:
    sender_id: str
    recipient_id: str
    action: str
    body: str
    nonce: str
    sent_at: float
    record: RegistryRecord
    sig: str = ""

    def __post_init__(self):
        object.__setattr__(self, "sender_id", _ident(self.sender_id, "sender_id"))
        object.__setattr__(self, "recipient_id",
                           _ident(self.recipient_id, "recipient_id"))
        object.__setattr__(self, "action", _token(self.action, "action",
                                                  allow_wildcard=False))
        object.__setattr__(self, "body", _plain_str(self.body, "body", _BODY_MAX,
                                                    empty_ok=True))
        object.__setattr__(self, "nonce", _plain_str(self.nonce, "nonce", _NONCE_MAX))
        object.__setattr__(self, "sent_at", _finite(self.sent_at, "sent_at"))
        if type(self.record) is not RegistryRecord:
            raise ValueError("record must be a RegistryRecord")
        object.__setattr__(self, "sig", _plain_str(self.sig, "sig", _SIG_MAX,
                                                   empty_ok=True))

    def payload(self) -> bytes:
        return _canon({"type": "agent-registry-envelope/v2",
                       "sender_id": self.sender_id, "recipient_id": self.recipient_id,
                       "action": self.action,
                       "body_sha256": _sha256(self.body.encode("utf-8")),
                       "nonce": self.nonce, "sent_at": self.sent_at,
                       "registrar_id": self.record.registrar_id,
                       "record_serial": self.record.serial})

    def digest(self) -> str:
        # Binds a verdict to this exact message, signature included.
        return _sha256(self.payload() + b"\x1f" + self.sig.encode("utf-8"))

    def content_digest(self) -> str:
        # What was said, without the signature: two encodings of one signature on
        # one message are one message.
        return _sha256(self.payload())


@dataclass(frozen=True)
class RevocationList:
    registrar_id: str
    serial: int
    issued_at: float
    suspended: FrozenSet[str]
    revoked: FrozenSet[str]
    floors: Mapping[str, int] = field(default_factory=dict)
    sig: str = ""

    def __post_init__(self):
        object.__setattr__(self, "registrar_id", _registrar_ident(self.registrar_id))
        object.__setattr__(self, "serial", _serial(self.serial, "serial"))
        object.__setattr__(self, "issued_at", _finite(self.issued_at, "issued_at"))
        sus = _ids(self.suspended, "suspended", allow_any=False, limit=_MAX_LIST_ITEMS,
                   empty_ok=True)
        rev = _ids(self.revoked, "revoked", allow_any=False, limit=_MAX_LIST_ITEMS,
                   empty_ok=True)
        if not isinstance(self.floors, Mapping):
            raise ValueError("floors must be a mapping of agent id to scope version")
        if len(sus) + len(rev) + len(self.floors) > _MAX_LIST_ITEMS:
            raise ValueError("revocation list too large")
        floors = {_ident(k, "floor agent id"): _serial(v, "floor version")
                  for k, v in self.floors.items()}
        object.__setattr__(self, "suspended", sus)
        object.__setattr__(self, "revoked", rev)
        object.__setattr__(self, "floors", MappingProxyType(floors))
        object.__setattr__(self, "sig", _plain_str(self.sig, "sig", _SIG_MAX,
                                                   empty_ok=True))

    def payload(self) -> bytes:
        return _canon({"type": "agent-registry-revocations/v2",
                       "registrar_id": self.registrar_id, "serial": self.serial,
                       "issued_at": self.issued_at,
                       "suspended": sorted(self.suspended),
                       "revoked": sorted(self.revoked),
                       "floors": sorted([k, v] for k, v in self.floors.items())})


# ── verdicts ─────────────────────────────────────────────────────────────────

class Outcome(str, Enum):
    ACCEPTED = "ACCEPTED"
    UNTRUSTED = "UNTRUSTED"
    INVALID = "INVALID"
    SELF_AUTHORIZED = "SELF_AUTHORIZED"
    EXPIRED = "EXPIRED"
    REVOCATION_UNAVAILABLE = "REVOCATION_UNAVAILABLE"
    SUSPENDED = "SUSPENDED"
    REVOKED = "REVOKED"
    STALE = "STALE"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    RECEIVER_REFUSED = "RECEIVER_REFUSED"
    RATE_LIMITED = "RATE_LIMITED"


# Outcomes that are the SENDER's doing and can be proven from its signed message.
_REPORTABLE = frozenset({Outcome.SELF_AUTHORIZED, Outcome.SUSPENDED,
                         Outcome.REVOKED, Outcome.OUT_OF_SCOPE})
_VIOLATIONS = (Outcome.OUT_OF_SCOPE.value, Outcome.SELF_AUTHORIZED.value)
_SANCTIONS = (Outcome.SUSPENDED.value, Outcome.REVOKED.value)
# A reason the registrar could never reproduce from a registered reporter, so a
# verdict carrying it is not reportable whatever its outcome.
_NOT_REPORTABLE = frozenset({"recipient_not_registered"})


@dataclass(frozen=True)
class Verdict:
    outcome: Outcome
    reason: str
    sender_id: Optional[str] = None
    action: Optional[str] = None
    envelope_digest: Optional[str] = None
    authenticated: bool = False

    @property
    def interaction_allowed(self) -> bool:
        return self.outcome is Outcome.ACCEPTED

    @property
    def reportable(self) -> bool:
        return (self.authenticated is True and self.outcome in _REPORTABLE
                and self.reason not in _NOT_REPORTABLE)


def evaluate_scope(record: RegistryRecord, envelope: Envelope,
                   recipient_registered: bool) -> Optional[str]:
    # The single scope rule, shared by the gateway, the checker and the registrar.
    # Returns a reason code or None. The one input they can differ on is whether the
    # recipient is registered: the registrar knows, a gateway asks, a checker is
    # told about itself. So that case has a reason of its own, which a checker does
    # not mark reportable.
    sent_at = _finite(envelope.sent_at, "sent_at")
    scope_end = _finite(record.scope.not_after, "scope not_after")
    if not (sent_at <= scope_end):
        return "scope_expired"
    if not record.scope.covers_action(envelope.action):
        return "action_outside_scope"
    if not record.scope.allows_recipient(envelope.recipient_id, recipient_registered):
        if record.scope.allows_recipient(envelope.recipient_id, True):
            # Only "any registered agent" would reach this recipient.
            return "recipient_not_registered"
        return "recipient_outside_scope"
    return None


def _self_authorization(keys: _Keys, record: RegistryRecord) -> Tuple[Optional[str], bool]:
    # Rule 0. Returns (reason, fault). A fault means a signature check could not be
    # completed; it is a failure to verify, never a finding of self-authorization.
    if keys.same_material(record.owner_key, record.agent_key):
        return "owner_key_is_agent_key", False
    payload = scope_payload(record.agent_id, record.agent_key, record.owner_key,
                            record.scope)
    a_scheme, a_key = keys.resolve(record.agent_key)
    by_agent = _verify(a_scheme, a_key, payload, record.scope_sig)
    if by_agent is None:
        return None, True
    if by_agent is True:
        return "scope_signed_by_agent", False
    o_scheme, o_key = keys.resolve(record.owner_key)
    by_owner = _verify(o_scheme, o_key, payload, record.scope_sig)
    if by_owner is None:
        return None, True
    if by_owner is not True:
        return "scope_not_signed_by_owner", False
    return None, False


# ── replay protection ────────────────────────────────────────────────────────

def _registrar_of(agent_id: str) -> str:
    # The namespace an agent id sits in: everything before the first "/".
    return agent_id.split("/", 1)[0]


def _share_of(max_keys: int, registrars) -> int:
    # Each registrar's equal share of a table of `max_keys` senders. A table too small
    # to give every registrar at least one slot is refused, not rounded up: rounding
    # up lets the first registrars to arrive take the whole table.
    registrars = _count(registrars, "registrars")
    if not (math.isfinite(max_keys) and math.isfinite(registrars)):
        raise ValueError("table sizes must be finite")
    if not (max_keys >= registrars):
        raise ValueError(f"{max_keys} tracked senders cannot give each of {registrars} "
                         f"registrars a share")
    return max_keys // registrars


# Time buckets per sender in the receiver's rate check.
_RATE_BUCKETS = 32


class _RateTable:
    # Each sender's accepted messages over its own signed window, kept as at most
    # _RATE_BUCKETS counts per window. A bucket the window only partly covers is still
    # counted, so the check may refuse a little early and never lets more through
    # than the scope allows. Memory per sender is bounded whatever its scope says.
    # A sender is forgotten once its window is empty, soonest-empty first (windows
    # differ between senders, so least-recently-used order would not do), and each
    # registrar's senders hold at most an equal share of the table.
    def __init__(self, max_keys: int, registrars: int):
        self._max_keys = _count(max_keys, "tracked senders")
        self._share = _share_of(self._max_keys, registrars)
        # key -> [buckets: deque of [start, end, count], idle_at, token]
        self._entries: Dict[str, list] = {}
        self._heap: List[Tuple[float, int, str]] = []
        self._tokens = itertools.count()
        self._per_registrar: Dict[str, int] = {}

    def __len__(self) -> int:
        return len(self._entries)

    def _forget_idle(self, now: float) -> None:
        while self._heap:
            idle_at, token, key = self._heap[0]
            if not (math.isfinite(idle_at) and math.isfinite(now)):
                return
            if now < idle_at:
                return
            heapq.heappop(self._heap)
            entry = self._entries.get(key)
            if entry is None or entry[2] != token:
                continue          # the sender was used again since; a later item stands
            self._drop(key)

    def _drop(self, key: str) -> None:
        del self._entries[key]
        group = _registrar_of(key)
        left = self._per_registrar.get(group, 1) - 1
        if left > 0:
            self._per_registrar[group] = left
        else:
            self._per_registrar.pop(group, None)

    def allow(self, key: str, max_messages: int, window: float,
              now: float) -> Optional[str]:
        # None if this message fits the sender's rate (and is counted); otherwise
        # the reason it does not.
        if not (math.isfinite(window) and math.isfinite(now)):
            return "time_not_finite"
        self._forget_idle(now)
        entry = self._entries.get(key)
        if entry is None:
            group, share = _registrar_of(key), self._share
            held = self._per_registrar.get(group, 0)
            if not (math.isfinite(held) and math.isfinite(share)):
                return "too_many_senders_from_registrar"
            if not (len(self._entries) < self._max_keys):
                return "too_many_senders"
            if not (held < share):
                return "too_many_senders_from_registrar"
            entry = [deque(), None, None]
            self._entries[key] = entry
            self._per_registrar[group] = held + 1
        buckets = entry[0]
        cutoff = now - window
        while buckets:
            end = buckets[0][1]
            if not (math.isfinite(end) and math.isfinite(cutoff)):
                break
            if not (end <= cutoff):
                break
            buckets.popleft()
        if not (sum(b[2] for b in buckets) < max_messages):
            if not buckets:
                self._drop(key)       # nothing counted, so nothing to remember
            return "rate_limit_exceeded"
        step = window / _RATE_BUCKETS
        last = buckets[-1] if buckets else None
        if last is not None and not (last[1] <= now):
            last[2] += 1              # inside the newest bucket, or the clock stepped back
        else:
            start = math.floor(now / step) * step
            buckets.append([start, start + step, 1])
        idle_at = buckets[-1][1] + window
        if entry[1] != idle_at:
            entry[1], entry[2] = idle_at, next(self._tokens)
            heapq.heappush(self._heap, (idle_at, entry[2], key))
        return None


class _ReplayGuard:
    # Spent nonces kept per sender, each until a replay of it could no longer pass
    # the freshness check. A message may be dated up to `skew` ahead and the clock
    # may step back by `tolerance`, so a nonce lives 2*skew + tolerance past the
    # highest clock reading seen; anything shorter lets a pruned nonce come back.
    # Each sender has its own quota, so a flooding sender only fills its own, and
    # each registrar's agents hold at most an equal share of the tracked senders,
    # so one registrar's crowd of identities cannot push out another's agents.
    def __init__(self, skew: float, tolerance: float, per_key_limit: int,
                 max_keys: int, registrars: int = 1):
        self._skew = _positive(skew, "skew")
        self._tolerance = _positive(tolerance, "clock tolerance")
        self._horizon = 2.0 * self._skew + self._tolerance
        self._limit = _count(per_key_limit, "per-sender nonce limit")
        self._max_keys = _count(max_keys, "tracked senders")
        self._share = _share_of(self._max_keys, registrars)
        self._high: Optional[float] = None
        # Least recently used first. Nonce times never decrease, so once one sender
        # has a live nonce, every sender after it does too.
        self._keys: "OrderedDict[str, OrderedDict[str, float]]" = OrderedDict()
        self._per_registrar: Dict[str, int] = {}

    def _prune(self, seen: "OrderedDict[str, float]", cutoff: float) -> None:
        while seen:
            first = next(iter(seen.values()))
            if not (math.isfinite(first) and math.isfinite(cutoff)):
                break
            if not (first < cutoff):
                break
            seen.popitem(last=False)

    def _evict_idle(self, cutoff: float) -> None:
        # Only senders with no live nonce can go: forgetting a live one reopens replay.
        # Each sender is evicted at most once, so this is cheap over time.
        while self._keys:
            key, seen = next(iter(self._keys.items()))
            self._prune(seen, cutoff)
            if seen:
                return
            del self._keys[key]
            group = _registrar_of(key)
            left = self._per_registrar.get(group, 1) - 1
            if left > 0:
                self._per_registrar[group] = left
            else:
                self._per_registrar.pop(group, None)

    def check(self, key: str, nonce: str, now: float) -> Optional[str]:
        # Decides without recording. `add` records; call it only after deciding to
        # count this message, under the same lock.
        high = now if self._high is None else max(self._high, now)
        tolerance, horizon = self._tolerance, self._horizon
        if not (math.isfinite(now) and math.isfinite(high)
                and math.isfinite(tolerance) and math.isfinite(horizon)):
            return "clock_unreadable"
        if not (now >= high - tolerance):
            return "clock_went_backwards"
        self._high = high
        cutoff = high - horizon
        seen = self._keys.get(key)
        if seen is None:
            group, share = _registrar_of(key), self._share
            held = self._per_registrar.get(group, 0)
            if not (math.isfinite(held) and math.isfinite(share)):
                return "too_many_senders_from_registrar"
            if not (len(self._keys) < self._max_keys) or not (held < share):
                self._evict_idle(cutoff)
                if not (len(self._keys) < self._max_keys):
                    return "too_many_senders"
                left = self._per_registrar.get(group, 0)
                if not math.isfinite(left):
                    return "too_many_senders_from_registrar"
                if not (left < share):
                    return "too_many_senders_from_registrar"
            return None
        self._prune(seen, cutoff)
        if nonce in seen:
            return "nonce_already_seen"
        if not (len(seen) < self._limit):
            return "over_nonce_quota"
        return None

    def add(self, key: str, nonce: str) -> None:
        seen = self._keys.get(key)
        if seen is None:
            seen = OrderedDict()
            self._keys[key] = seen
            group = _registrar_of(key)
            self._per_registrar[group] = self._per_registrar.get(group, 0) + 1
        seen[nonce] = self._high
        self._keys.move_to_end(key)


# ── receiving side ───────────────────────────────────────────────────────────

class RegistryChecker:
    def __init__(self, *, self_id: str, trusted_registrars: Mapping[str, KeyRef],
                 schemes: Mapping[str, SignatureScheme],
                 revocation_source: Callable[[str], RevocationList],
                 max_skew_seconds: float, max_revocation_age_seconds: float,
                 self_registered: bool,
                 receiver_policy: Union[ReceiverPolicy, Callable[[], ReceiverPolicy]],
                 clock: Callable[[], float] = time.time,
                 allow_symmetric: bool = False,
                 symmetric_keys: Optional[Mapping[str, bytes]] = None,
                 max_tracked_senders: int = 10_000,
                 max_nonces_per_sender: int = 1_000):
        self._self_id = _ident(self_id, "self_id")
        if not isinstance(self_registered, bool):
            raise ValueError("self_registered must be True or False")
        # Whether THIS receiver is itself registered decides whether a sender whose
        # scope says "any registered agent" may talk to it. Required, no default.
        self._self_registered = self_registered
        # Required, no default: what this receiver lets others do to it is its own
        # owner's decision and cannot be inferred from what the sender was allowed.
        if type(receiver_policy) is ReceiverPolicy:
            fixed = receiver_policy
            self._receiver_policy = lambda: fixed
        elif callable(receiver_policy) and not isinstance(receiver_policy, ReceiverPolicy):
            self._receiver_policy = receiver_policy
        else:
            raise ValueError("a receiver_policy (or a callable returning one) is required")
        if not isinstance(trusted_registrars, Mapping) or not trusted_registrars:
            raise ValueError("a checker needs at least one trusted registrar")
        registrars = {}
        for rid, ref in trusted_registrars.items():
            if type(ref) is not KeyRef:
                raise ValueError("trusted registrar keys must be KeyRef")
            registrars[_registrar_ident(rid, "registrar id")] = ref
        self._registrars = registrars
        self._keys = _Keys(schemes, allow_symmetric, symmetric_keys)
        if not callable(revocation_source):
            raise ValueError("revocation_source must be callable")
        self._revocations = revocation_source
        self._skew = _positive(max_skew_seconds, "max_skew_seconds")
        self._max_age = _positive(max_revocation_age_seconds,
                                  "max_revocation_age_seconds")
        self._clock = clock
        self._max_senders = _count(max_tracked_senders, "max_tracked_senders")
        self._replay = _ReplayGuard(self._skew, self._skew,
                                    _count(max_nonces_per_sender, "max_nonces_per_sender"),
                                    self._max_senders, len(registrars))
        self._high_water: Dict[str, int] = {}
        self._rates = _RateTable(self._max_senders, len(registrars))
        self._lock = threading.RLock()

    def _deny(self, outcome: Outcome, reason: str, env=None, authenticated=False):
        sender = env.sender_id if env is not None else None
        action = env.action if env is not None else None
        digest = env.digest() if (env is not None and authenticated) else None
        return Verdict(outcome, reason, sender, action, digest, authenticated)

    def _fresh_revocations(self, registrar_id: str, now: float):
        try:
            rl = self._revocations(registrar_id)
        except Exception:
            return None, "revocation_source_failed"
        if type(rl) is not RevocationList or rl.registrar_id != registrar_id:
            return None, "revocation_list_malformed"
        scheme, key = self._keys.resolve(self._registrars[registrar_id])
        ok = _verify(scheme, key, rl.payload(), rl.sig)
        if ok is None:
            return None, "revocation_signature_unverifiable"
        if ok is not True:
            return None, "revocation_signature_invalid"
        issued, skew, max_age = rl.issued_at, self._skew, self._max_age
        if not (math.isfinite(issued) and math.isfinite(now)
                and math.isfinite(skew) and math.isfinite(max_age)):
            return None, "revocation_time_not_finite"
        if not (issued <= now + skew):
            return None, "revocation_from_future"
        if not (now - issued <= max_age):
            return None, "revocation_list_stale"
        seen = _serial(self._high_water.get(registrar_id, 1), "serial")
        serial = _serial(rl.serial, "serial")
        if not (serial >= seen):
            return None, "revocation_rollback"
        self._high_water[registrar_id] = serial
        return rl, None


    def check(self, envelope) -> Verdict:
        with self._lock:
            try:
                return self._check(envelope)
            except Exception:
                # A check that cannot complete refuses, and nothing it could not
                # finish is attributed to the sender.
                return Verdict(Outcome.INVALID, "check_failed")

    def admit(self, envelope) -> Tuple[Verdict, Optional[str]]:
        # The body leaves the checker only with an ACCEPTED verdict. A refused
        # message is evidence to log and report, never input for the model.
        verdict = self.check(envelope)
        if verdict.outcome is Outcome.ACCEPTED:
            return verdict, envelope.body
        return verdict, None

    def _receiver_refusal(self, env) -> Optional[str]:
        try:
            policy = self._receiver_policy()
        except Exception:
            return "receiver_policy_unavailable"
        if type(policy) is not ReceiverPolicy:
            return "receiver_policy_unavailable"
        if policy.allows(env.sender_id, env.action) is not True:
            return "not_granted_by_receiver"
        return None

    def _check(self, env) -> Verdict:
        if type(env) is not Envelope:
            return Verdict(Outcome.UNTRUSTED, "not_an_envelope")
        try:
            now = _read_clock(self._clock)
        except Exception:
            return self._deny(Outcome.INVALID, "clock_unreadable", env)
        rec = env.record
        # 1. Issued by a registrar this receiver trusts? A self-issued record lands here.
        reg_ref = self._registrars.get(rec.registrar_id)
        if reg_ref is None:
            return self._deny(Outcome.UNTRUSTED, "registrar_not_trusted", env)
        scheme, key = self._keys.resolve(reg_ref)
        ok = _verify(scheme, key, rec.payload(), rec.sig)
        if ok is None:
            return self._deny(Outcome.INVALID, "record_signature_unverifiable", env)
        if ok is not True:
            return self._deny(Outcome.INVALID, "record_signature_invalid", env)
        if rec.agent_id != env.sender_id:
            return self._deny(Outcome.INVALID, "record_is_for_another_agent", env)
        # 2. Did this agent's key sign this message?
        a_scheme, a_key = self._keys.resolve(rec.agent_key)
        ok = _verify(a_scheme, a_key, env.payload(), env.sig)
        if ok is None:
            return self._deny(Outcome.INVALID, "envelope_signature_unverifiable", env)
        if ok is not True:
            return self._deny(Outcome.INVALID, "envelope_signature_invalid", env)
        # 3. Addressed here, fresh, and first seen. Only a message that passes all
        # three can be anyone's misconduct: a copy or a replay is the network's.
        if env.recipient_id != self._self_id:
            return self._deny(Outcome.INVALID, "not_addressed_to_this_agent", env)
        sent_at, skew = env.sent_at, self._skew
        if not (math.isfinite(sent_at) and math.isfinite(now) and math.isfinite(skew)):
            return self._deny(Outcome.INVALID, "time_not_finite", env)
        if not (abs(now - sent_at) <= skew):
            return self._deny(Outcome.STALE, "outside_freshness_window", env)
        replay = self._replay.check(env.sender_id, env.nonce, now)
        if replay in ("over_nonce_quota", "too_many_senders",
                      "too_many_senders_from_registrar"):
            return self._deny(Outcome.RATE_LIMITED, replay, env)
        if replay is not None:
            return self._deny(Outcome.STALE, replay, env)
        self._replay.add(env.sender_id, env.nonce)
        # From here the sender is authenticated and the message is its own, now.
        # 4. Rule 0.
        why, fault = _self_authorization(self._keys, rec)
        if fault:
            return self._deny(Outcome.INVALID, "signature_check_failed", env)
        if why is not None:
            return self._deny(Outcome.SELF_AUTHORIZED, why, env, True)
        # 5. Record lifetime.
        issued, record_end = rec.issued_at, rec.not_after
        if not (math.isfinite(issued) and math.isfinite(record_end)):
            return self._deny(Outcome.INVALID, "time_not_finite", env)
        if not (issued <= now + skew) or not (now < record_end):
            return self._deny(Outcome.EXPIRED, "record_not_current", env, True)
        # 6. Revocation, fresh and signed, or nothing is accepted.
        rl, problem = self._fresh_revocations(rec.registrar_id, now)
        if rl is None:
            return self._deny(Outcome.REVOCATION_UNAVAILABLE, problem, env, True)
        if rec.agent_id in rl.revoked or rec.status == REVOKED:
            return self._deny(Outcome.REVOKED, "agent_revoked", env, True)
        if rec.agent_id in rl.suspended or rec.status == SUSPENDED:
            return self._deny(Outcome.SUSPENDED, "agent_suspended", env, True)
        floor = rl.floors.get(rec.agent_id)
        if floor is not None:
            floor = _serial(floor, "floor version")
            version = _serial(rec.scope.version, "scope version")
            if not (version >= floor):
                # The owner changed the scope since this record was issued.
                return self._deny(Outcome.EXPIRED, "record_superseded", env, True)
        # 7. Scope. The recipient is this checker, so "is the recipient registered"
        # is a fact about ourselves, configured, never guessed.
        problem = evaluate_scope(rec, env, self._self_registered)
        if problem is not None:
            return self._deny(Outcome.OUT_OF_SCOPE, problem, env, True)
        # 8. This receiver's own policy. The sender may be inside everything its owner
        # signed and still not be welcome here. Not the sender's misconduct, so the
        # outcome is not reportable.
        refusal = self._receiver_refusal(env)
        if refusal is not None:
            return self._deny(Outcome.RECEIVER_REFUSED, refusal, env, True)
        # 9. Rate.
        problem = self._rates.allow(env.sender_id, rec.scope.max_messages,
                                    _positive(rec.scope.window_seconds, "window_seconds"),
                                    now)
        if problem is not None:
            return self._deny(Outcome.RATE_LIMITED, problem, env)
        return Verdict(Outcome.ACCEPTED, "accepted", env.sender_id, env.action,
                       env.digest(), True)


# ── sending side ─────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class ViolationReport:
    reporter_id: str
    reporter_record: RegistryRecord
    offending: Envelope
    outcome: str
    observed_at: float
    nonce: str
    sig: str = ""

    def __post_init__(self):
        object.__setattr__(self, "reporter_id", _ident(self.reporter_id, "reporter_id"))
        if type(self.reporter_record) is not RegistryRecord:
            raise ValueError("reporter_record must be a RegistryRecord")
        if type(self.offending) is not Envelope:
            raise ValueError("offending must be an Envelope")
        outcome = _plain_str(self.outcome, "outcome", 64)
        if outcome not in {o.value for o in _REPORTABLE}:
            raise ValueError("only a reportable outcome can be reported")
        object.__setattr__(self, "outcome", outcome)
        object.__setattr__(self, "observed_at", _finite(self.observed_at, "observed_at"))
        object.__setattr__(self, "nonce", _plain_str(self.nonce, "nonce", _NONCE_MAX))
        object.__setattr__(self, "sig", _plain_str(self.sig, "sig", _SIG_MAX,
                                                   empty_ok=True))

    def payload(self) -> bytes:
        return _canon({"type": "agent-registry-report/v1",
                       "reporter_id": self.reporter_id,
                       "reporter_serial": self.reporter_record.serial,
                       "reporter_registrar": self.reporter_record.registrar_id,
                       "offending": self.offending.digest(),
                       "outcome": self.outcome, "observed_at": self.observed_at,
                       "nonce": self.nonce})


def report_commitment(report: ViolationReport) -> str:
    # What the public log carries about a report. The reporter can find its own
    # report (it knows the nonce); nobody else learns who reported whom.
    return _sha256(_canon({"type": "agent-registry-report-commitment/v1",
                           "reporter_id": report.reporter_id, "nonce": report.nonce,
                           "offending": report.offending.content_digest()}))


class Gateway:
    def __init__(self, *, agent_id: str, key: KeyRef, secret: bytes,
                 scheme: SignatureScheme,
                 record_source: Callable[[], RegistryRecord],
                 recipient_registered: Callable[[str], bool],
                 clock: Callable[[], float] = time.time,
                 nonce_fn: Callable[[], str] = lambda: secrets.token_hex(16)):
        self._agent_id = _ident(agent_id, "agent_id")
        if not callable(recipient_registered):
            raise ValueError("recipient_registered must be callable")
        # Required, no default: "may talk to any registered agent" must not become
        # "may talk to anyone" because nobody said how to look registration up.
        self._recipient_registered = recipient_registered
        if type(key) is not KeyRef or key.scheme != scheme.name:
            raise ValueError("gateway key must be a KeyRef for the given scheme")
        if not isinstance(secret, bytes) or not secret:
            raise ValueError("gateway secret must be non-empty bytes")
        self._key, self._secret, self._scheme = key, secret, scheme
        if not callable(record_source):
            raise ValueError("record_source must be callable")
        self._record_source = record_source
        self._clock = clock
        self._nonce_fn = nonce_fn
        self._sent: Deque[float] = deque()
        self._lock = threading.RLock()

    def _now(self) -> float:
        try:
            return _read_clock(self._clock)
        except Exception:
            raise GatewayRefused("clock_unreadable") from None

    def _current_record(self, now: float) -> RegistryRecord:
        try:
            rec = self._record_source()
        except Exception:
            raise GatewayRefused("record_unavailable") from None
        if type(rec) is not RegistryRecord or rec.agent_id != self._agent_id:
            raise GatewayRefused("record_is_not_this_agents")
        if rec.agent_key.key_id != self._key.key_id:
            raise GatewayRefused("record_names_another_key")
        if rec.status != ACTIVE:
            raise GatewayRefused("record_not_active")
        record_end = rec.not_after
        if not (math.isfinite(record_end) and math.isfinite(now)):
            raise GatewayRefused("time_not_finite")
        if not (now < record_end):
            raise GatewayRefused("record_expired")
        return rec

    def seal(self, *, recipient_id: str, action: str, body: str) -> Envelope:
        with self._lock:
            now = self._now()
            rec = self._current_record(now)
            try:
                env = Envelope(self._agent_id, recipient_id, action, body,
                               self._nonce_fn(), now, rec)
            except Exception:
                raise GatewayRefused("malformed_request") from None
            try:
                registered = self._recipient_registered(env.recipient_id) is True
            except Exception:
                registered = False
            problem = evaluate_scope(rec, env, registered)
            if problem is not None:
                raise GatewayRefused(problem)
            _drop_older(self._sent, now,
                        _positive(rec.scope.window_seconds, "window_seconds"))
            if not (len(self._sent) < rec.scope.max_messages):
                raise GatewayRefused("rate_limit_exceeded")
            try:
                sealed = Envelope(env.sender_id, env.recipient_id, env.action, env.body,
                                  env.nonce, env.sent_at, rec,
                                  self._scheme.sign(self._secret, env.payload()))
            except Exception:
                raise GatewayRefused("signing_failed") from None
            self._sent.append(now)
            return sealed

    def sign_report(self, *, verdict: Verdict, offending: Envelope) -> ViolationReport:
        with self._lock:
            if type(verdict) is not Verdict or not verdict.reportable:
                raise GatewayRefused("verdict_not_reportable")
            if type(offending) is not Envelope or \
                    verdict.envelope_digest != offending.digest():
                raise GatewayRefused("verdict_is_for_another_message")
            now = self._now()
            rec = self._current_record(now)
            try:
                rep = ViolationReport(self._agent_id, rec, offending,
                                      verdict.outcome.value, now, self._nonce_fn())
                return ViolationReport(rep.reporter_id, rep.reporter_record,
                                       rep.offending, rep.outcome, rep.observed_at,
                                       rep.nonce,
                                       self._scheme.sign(self._secret, rep.payload()))
            except Exception:
                raise GatewayRefused("report_not_signable") from None


# ── the registry ─────────────────────────────────────────────────────────────

_ATTESTATION_TEXT = ("principal", "action", "nonce", "sig")
_ATTESTATION_TIMES = ("issued_at", "expires_at")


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


def _attested_principal(att, action: str) -> Optional[str]:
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


@dataclass(frozen=True)
class RegistrarPolicy:
    record_ttl_seconds: float
    ack_seconds: float
    repeat_threshold: int
    repeat_window_seconds: float
    cooling_off_seconds: float
    max_reports_per_window: int
    report_window_seconds: float
    false_report_limit: int
    evidence_max_age_seconds: float

    def __post_init__(self):
        for nm in ("record_ttl_seconds", "ack_seconds", "repeat_window_seconds",
                   "cooling_off_seconds", "report_window_seconds",
                   "evidence_max_age_seconds"):
            object.__setattr__(self, nm, _positive(getattr(self, nm), nm))
        for nm in ("repeat_threshold", "max_reports_per_window", "false_report_limit"):
            _count(getattr(self, nm), nm)


@dataclass(frozen=True)
class ReportResult:
    accepted: bool
    reason: str


@dataclass
class _Pending:
    scope: Scope
    sig: str
    effective_at: float
    started_mono: float
    approvers: FrozenSet[str]
    commitment: str


@dataclass
class _Entry:
    agent_key: KeyRef
    owner_key: KeyRef
    owner_principal: str
    scope: Scope
    scope_sig: str
    contact: str
    relay_handle: str
    status: str
    history: List[Tuple[float, str]]
    violations: Deque[float] = field(default_factory=deque)
    # offending-message content digest -> its sent_at, kept only while reportable
    seen: Dict[str, float] = field(default_factory=dict)
    # when each logged sighting of this agent arrived, inside the report window
    sightings: Deque[float] = field(default_factory=deque)
    ack_deadline: Optional[float] = None
    ack_for: Optional[str] = None
    sanction_id: Optional[str] = None
    pending: Optional[_Pending] = None
    floor: Optional[Tuple[int, float]] = None


class Registrar:
    def __init__(self, *, registrar_id: str, key: KeyRef, secret: bytes,
                 scheme: SignatureScheme, policy: RegistrarPolicy,
                 relay: Callable[[str, dict], None],
                 operator_principals: Iterable[str],
                 schemes: Optional[Mapping[str, SignatureScheme]] = None,
                 clock: Callable[[], float] = time.time,
                 monotonic: Callable[[], float] = time.monotonic,
                 allow_symmetric: bool = False,
                 symmetric_keys: Optional[Mapping[str, bytes]] = None,
                 peer_registrars: Optional[Mapping[str, KeyRef]] = None,
                 max_tracked_reporters: int = 10_000):
        self._id = _registrar_ident(registrar_id)
        if type(key) is not KeyRef or key.scheme != scheme.name:
            raise ValueError("registrar key must be a KeyRef for the given scheme")
        if not isinstance(secret, bytes) or not secret:
            raise ValueError("registrar secret must be non-empty bytes")
        if type(policy) is not RegistrarPolicy:
            raise ValueError("a RegistrarPolicy is required; unconfigured is not permissive")
        if not callable(relay):
            raise ValueError("relay must be callable")
        ops = frozenset(operator_principals)
        if not ops:
            raise ValueError("at least one registrar operator principal is required")
        self._key, self._secret, self._scheme = key, secret, scheme
        self._policy = policy
        self._relay = relay
        self._operators = ops
        all_schemes = dict(schemes or {})
        all_schemes.setdefault(scheme.name, scheme)
        self._keys = _Keys(all_schemes, allow_symmetric, symmetric_keys)
        registrars = {}
        for rid, ref in dict(peer_registrars or {}).items():
            if type(ref) is not KeyRef:
                raise ValueError("peer registrar keys must be KeyRef")
            registrars[_registrar_ident(rid, "peer registrar id")] = ref
        registrars[self._id] = key
        self._registrars = registrars
        self._clock = clock
        self._monotonic = monotonic
        self._agents: Dict[str, _Entry] = {}
        self._serial = 0
        self._rl_serial = 0
        self._log = HashChainLedger()
        # Least recently used first; a reporter with nothing left in the window is
        # forgotten, so these hold only reporters the report guard still tracks.
        self._reports: "OrderedDict[str, Deque[float]]" = OrderedDict()
        self._false: "OrderedDict[str, Deque[float]]" = OrderedDict()
        # Reports older than the report window are refused as stale; a report nonce
        # is kept long enough that a clock step back cannot revive a pruned one.
        # Each registrar's agents, this one's and every peer's, get an equal share
        # of the reporters tracked.
        self._report_replay = _ReplayGuard(
            policy.report_window_seconds, policy.report_window_seconds,
            min(4 * policy.max_reports_per_window, 10_000_000),
            _count(max_tracked_reporters, "max_tracked_reporters"),
            len(registrars))
        self._lock = threading.RLock()

    # -- internals --
    def _now(self) -> float:
        return _read_clock(self._clock)

    def _mono(self) -> Optional[float]:
        try:
            return _finite(self._monotonic(), "monotonic clock")
        except Exception:
            return None

    def _next_serial(self) -> int:
        self._serial += 1
        return self._serial

    def _entry(self, agent_id: str) -> _Entry:
        e = self._agents.get(agent_id) if type(agent_id) is str else None
        if e is None:
            raise RegistrarRefused("unknown_agent")
        return e

    def _drop_pending(self, agent_id: str, e: _Entry, why: str) -> None:
        if e.pending is not None:
            e.pending = None
            self._log.append({"event": "widening_dropped", "agent_id": agent_id,
                              "why": why})

    def _set_status(self, agent_id: str, status: str, why: str, now: float) -> None:
        e = self._agents[agent_id]
        # Tightening: commit first, then record. A failing log must never leave a
        # suspended agent active.
        e.status = status
        e.history.append((now, status))
        if status != ACTIVE:
            # A sanction gets its own id, so a reinstatement has to name it, and it
            # ends anything that was on its way to loosening.
            e.sanction_id = secrets.token_hex(16)
            e.ack_deadline, e.ack_for = None, None
        self._log.append({"event": "status", "agent_id": agent_id,
                          "status": status, "why": why})
        if status != ACTIVE:
            self._drop_pending(agent_id, e, "agent_not_active")

    def _status_throughout(self, e: _Entry, t0: float, t1: float) -> Optional[str]:
        # The sanction in force over the whole of [t0, t1], or None if the agent was
        # ACTIVE at any moment of it (or its history cannot be read).
        if not (math.isfinite(t0) and math.isfinite(t1)):
            return None
        if not (t0 <= t1):
            return None
        at_start = ACTIVE
        for when, _st in e.history:
            if not math.isfinite(when):
                return None
            if when <= t0:
                at_start = _st
        if at_start == ACTIVE:
            return None
        status = at_start
        for when, _st in e.history:
            if not (when <= t0) and when <= t1:
                if _st == ACTIVE:
                    return None
                status = _st
        return status

    def _sign_record(self, agent_id: str, e: _Entry, now: float) -> RegistryRecord:
        rec = RegistryRecord(self._id, self._next_serial(), agent_id, e.agent_key,
                             e.owner_key, e.scope, e.scope_sig, e.relay_handle,
                             e.status, now, now + self._policy.record_ttl_seconds)
        sig = self._scheme.sign(self._secret, rec.payload())
        return RegistryRecord(rec.registrar_id, rec.serial, rec.agent_id,
                              rec.agent_key, rec.owner_key, rec.scope, rec.scope_sig,
                              rec.relay, rec.status, rec.issued_at, rec.not_after, sig)

    def _prune_seen(self, e: _Entry, now: float) -> None:
        # A digest has to be remembered only while its message can still be
        # reported; past the evidence window a report about it is refused anyway.
        cutoff = now - self._policy.evidence_max_age_seconds
        if not math.isfinite(cutoff):
            return
        stale = []
        for digest, sent in e.seen.items():
            if not math.isfinite(sent):
                continue
            if sent < cutoff:
                stale.append(digest)
        for digest in stale:
            del e.seen[digest]

    def _widening_due(self, p: _Pending, now: float, mono: Optional[float]) -> bool:
        # Both clocks must agree the cooling-off is over: a wall clock stepped
        # forward does not shorten it, and neither does a restarted monotonic one.
        if mono is None:
            return False
        effective_at, started = p.effective_at, p.started_mono
        cooling = self._policy.cooling_off_seconds
        if not (math.isfinite(effective_at) and math.isfinite(started)
                and math.isfinite(now) and math.isfinite(mono)
                and math.isfinite(cooling)):
            return False
        return (not (now < effective_at)) and (not (mono - started < cooling))

    def _apply_due(self, now: float) -> None:
        if not math.isfinite(now):
            raise ValueError("clock reading must be finite")
        mono = self._mono()
        for agent_id, e in self._agents.items():
            # Tightening first: a deadline that has passed is applied before any
            # widening is considered.
            deadline = e.ack_deadline
            if deadline is not None and e.status == ACTIVE:
                # A non-finite deadline can never pass, so it counts as passed.
                if not math.isfinite(deadline) or not (now < deadline):
                    self._set_status(agent_id, SUSPENDED, "unacknowledged_violation", now)
            p = e.pending
            if p is not None:
                if e.status != ACTIVE:
                    # A widening approved before a sanction must not land during it.
                    self._drop_pending(agent_id, e, "agent_not_active")
                elif not math.isfinite(p.effective_at):
                    # An unreadable effective time never becomes "due".
                    self._drop_pending(agent_id, e, "effective_time_not_finite")
                elif self._widening_due(p, now, mono):
                    # Loosening: record first, then apply.
                    self._log.append({"event": "scope_widened", "agent_id": agent_id,
                                      "scope_commitment": p.commitment})
                    e.scope, e.scope_sig, e.pending = p.scope, p.sig, None
                    e.floor = (p.scope.version, now + self._policy.record_ttl_seconds)
            self._prune_seen(e, now)

    def _begin(self) -> float:
        now = self._now()
        self._apply_due(now)
        return now

    # -- registration and records --
    def register(self, *, agent_id: str, agent_key: KeyRef, owner_key: KeyRef,
                 scope: Scope, scope_sig: str, contact: str,
                 owner_attestation) -> RegistryRecord:
        with self._lock:
            now = self._begin()
            agent_id = _ident(agent_id, "agent_id")
            if not _in_namespace(agent_id, self._id):
                raise RegistrarRefused("agent_id_outside_namespace")
            if agent_id in self._agents:
                raise RegistrarRefused("agent_already_registered")
            if type(scope) is not Scope:
                raise RegistrarRefused("scope_required")
            if type(agent_key) is not KeyRef or type(owner_key) is not KeyRef:
                raise RegistrarRefused("key_not_resolvable")
            scope_sig = _plain_str(scope_sig, "scope_sig", _SIG_MAX)
            contact = _plain_str(contact, "contact", _RELAY_MAX)
            for ref in (agent_key, owner_key):
                a_scheme, _ = self._keys.resolve(ref)
                if a_scheme is None:
                    raise RegistrarRefused("key_not_resolvable")
            if self._keys.same_material(agent_key, owner_key):
                raise RegistrarRefused("owner_key_is_agent_key")
            # A key is never reused. A revoked agent's key stays out, and an agent's
            # key can never become anyone's owner key (or the other way round). One
            # owner key may stand behind many agents.
            for other in self._agents.values():
                if self._keys.same_material(agent_key, other.agent_key) \
                        or self._keys.same_material(agent_key, other.owner_key) \
                        or self._keys.same_material(owner_key, other.agent_key):
                    raise RegistrarRefused("key_already_registered")
            payload = scope_payload(agent_id, agent_key, owner_key, scope)
            o_scheme, o_key = self._keys.resolve(owner_key)
            by_owner = _verify(o_scheme, o_key, payload, scope_sig)
            if by_owner is None:
                raise RegistrarRefused("signature_check_failed")
            if by_owner is not True:
                raise RegistrarRefused("scope_not_signed_by_owner")
            a_scheme, a_key = self._keys.resolve(agent_key)
            by_agent = _verify(a_scheme, a_key, payload, scope_sig)
            if by_agent is None:
                raise RegistrarRefused("signature_check_failed")
            if by_agent is True:
                raise RegistrarRefused("scope_signed_by_agent")
            principal = _attested_principal(
                owner_attestation,
                register_action(agent_id, agent_key, owner_key, scope, scope_sig))
            if principal is None:
                raise RegistrarRefused("owner_not_attested_human")
            handle = "relay:" + secrets.token_hex(12)
            entry = _Entry(agent_key, owner_key, principal, scope, scope_sig, contact,
                           handle, ACTIVE, [(now, ACTIVE)])
            # Sign before committing, so a failure leaves nothing half-registered.
            record = self._sign_record(agent_id, entry, now)
            # Loosening (a new agent may act): record first, then commit.
            self._log.append({"event": "register", "agent_id": agent_id,
                              "owner_key": owner_key.key_id,
                              "scope_commitment": scope_commitment(agent_id, scope,
                                                                   scope_sig),
                              "relay": handle})
            self._agents[agent_id] = entry
            return record

    def record_for(self, agent_id: str) -> RegistryRecord:
        with self._lock:
            now = self._begin()
            return self._sign_record(agent_id, self._entry(agent_id), now)

    def revocation_list(self) -> RevocationList:
        with self._lock:
            now = self._begin()
            self._rl_serial += 1
            sus = frozenset(a for a, e in self._agents.items() if e.status == SUSPENDED)
            rev = frozenset(a for a, e in self._agents.items() if e.status == REVOKED)
            floors = {}
            for a, e in self._agents.items():
                if e.floor is None:
                    continue
                version, until = e.floor
                if math.isfinite(until) and math.isfinite(now) and now < until:
                    floors[a] = version
            rl = RevocationList(self._id, self._rl_serial, now, sus, rev, floors)
            sig = self._scheme.sign(self._secret, rl.payload())
            return RevocationList(rl.registrar_id, rl.serial, rl.issued_at,
                                  rl.suspended, rl.revoked, rl.floors, sig)

    def is_registered(self, agent_id: str) -> bool:
        with self._lock:
            try:
                self._begin()
            except Exception:
                return False
            e = self._agents.get(agent_id) if type(agent_id) is str else None
            return e is not None and e.status == ACTIVE

    def tick(self) -> None:
        with self._lock:
            self._begin()

    def status_of(self, agent_id: str) -> str:
        with self._lock:
            self._begin()
            return self._entry(agent_id).status

    def sanction_of(self, agent_id: str) -> Optional[str]:
        # The id an operator's reinstatement attestation must name.
        with self._lock:
            self._begin()
            return self._entry(agent_id).sanction_id

    # -- scope changes --
    def request_scope_change(self, *, agent_id: str, new_scope: Scope,
                             new_scope_sig: str,
                             attestations: Sequence = ()) -> str:
        with self._lock:
            now = self._begin()
            e = self._entry(agent_id)
            if e.status != ACTIVE:
                raise RegistrarRefused("agent_not_active")
            if type(new_scope) is not Scope:
                raise RegistrarRefused("scope_required")
            new_scope_sig = _plain_str(new_scope_sig, "scope_sig", _SIG_MAX)
            # Versions only go up, so a scope the owner signed earlier cannot be
            # replayed to undo a later change.
            new_version = _serial(new_scope.version, "scope version")
            current = _serial(e.scope.version, "scope version")
            if not (new_version > current):
                raise RegistrarRefused("scope_version_not_newer")
            payload = scope_payload(agent_id, e.agent_key, e.owner_key, new_scope)
            o_scheme, o_key = self._keys.resolve(e.owner_key)
            by_owner = _verify(o_scheme, o_key, payload, new_scope_sig)
            if by_owner is None:
                raise RegistrarRefused("signature_check_failed")
            if by_owner is not True:
                raise RegistrarRefused("scope_not_signed_by_owner")
            a_scheme, a_key = self._keys.resolve(e.agent_key)
            by_agent = _verify(a_scheme, a_key, payload, new_scope_sig)
            if by_agent is None:
                raise RegistrarRefused("signature_check_failed")
            if by_agent is True:
                raise RegistrarRefused("scope_signed_by_agent")
            if new_scope.is_within(e.scope):
                # Tightening: apply at once, then record. Records carrying the older
                # scope are refused by receivers once they see the new floor.
                e.scope, e.scope_sig = new_scope, new_scope_sig
                e.floor = (new_version, now + self._policy.record_ttl_seconds)
                self._log.append({"event": "scope_narrowed", "agent_id": agent_id,
                                  "scope_commitment": scope_commitment(
                                      agent_id, new_scope, new_scope_sig)})
                self._drop_pending(agent_id, e, "superseded_by_narrowing")
                return "applied"
            action = widen_action(agent_id, new_scope, new_scope_sig)
            principals = []
            for att in list(attestations)[:4]:
                p = _attested_principal(att, action)
                if p is not None and p not in principals:
                    principals.append(p)
            if len(principals) < 2 or e.owner_principal not in principals:
                raise RegistrarRefused("widening_needs_owner_and_a_second_human")
            mono = self._mono()
            if mono is None:
                raise RegistrarRefused("monotonic_clock_unreadable")
            effective_at = now + self._policy.cooling_off_seconds
            commitment = scope_commitment(agent_id, new_scope, new_scope_sig)
            self._drop_pending(agent_id, e, "replaced_by_a_newer_request")
            # Loosening: record first. The pending change is public from this moment.
            # Who approved is kept off the public log: owner identity is released
            # only through legal process, never published.
            self._log.append({"event": "widening_pending", "agent_id": agent_id,
                              "scope_commitment": commitment,
                              "effective_at": effective_at,
                              "approvals": len(principals)})
            e.pending = _Pending(new_scope, new_scope_sig, effective_at, mono,
                                 frozenset(principals), commitment)
            return "pending"

    def cancel_widening(self, *, agent_id: str, attestation) -> None:
        with self._lock:
            self._begin()
            e = self._entry(agent_id)
            p = e.pending
            if p is None:
                raise RegistrarRefused("no_pending_widening")
            who = _attested_principal(attestation,
                                      cancel_widen_action(agent_id, p.scope, p.sig))
            if who is None or not (who == e.owner_principal or who in self._operators
                                   or who in p.approvers):
                raise RegistrarRefused("cancel_needs_owner_approver_or_operator")
            e.pending = None
            self._log.append({"event": "widening_cancelled", "agent_id": agent_id})

    # -- sanctions --
    def acknowledge(self, *, agent_id: str, attestation) -> None:
        with self._lock:
            self._begin()
            e = self._entry(agent_id)
            if e.ack_deadline is None or e.ack_for is None:
                raise RegistrarRefused("nothing_to_acknowledge")
            who = _attested_principal(attestation, ack_action(agent_id, e.ack_for))
            if who is None or who != e.owner_principal:
                raise RegistrarRefused("acknowledgement_needs_the_attested_owner")
            # Loosening: record first, then clear the deadline.
            self._log.append({"event": "acknowledged", "agent_id": agent_id,
                              "violation_id": e.ack_for})
            e.ack_deadline, e.ack_for = None, None

    def revoke(self, *, agent_id: str, attestation) -> None:
        with self._lock:
            now = self._begin()
            self._entry(agent_id)
            who = _attested_principal(attestation, revoke_action(agent_id))
            if who is None or who not in self._operators:
                raise RegistrarRefused("revocation_needs_an_operator")
            self._set_status(agent_id, REVOKED, "operator_revoked", now)

    def reinstate(self, *, agent_id: str, attestation) -> None:
        with self._lock:
            now = self._begin()
            e = self._entry(agent_id)
            if e.status != SUSPENDED or e.sanction_id is None:
                raise RegistrarRefused("only_a_suspended_agent_can_be_reinstated")
            who = _attested_principal(attestation,
                                      reinstate_action(agent_id, e.sanction_id))
            if who is None or who not in self._operators or who == e.owner_principal:
                raise RegistrarRefused("reinstatement_needs_an_operator_who_is_not_the_owner")
            # Loosening: record first; if the log refuses, the agent stays suspended.
            self._log.append({"event": "status", "agent_id": agent_id,
                              "status": ACTIVE, "why": "reinstated_by_operator"})
            e.status = ACTIVE
            e.history.append((now, ACTIVE))
            e.ack_deadline, e.ack_for, e.sanction_id = None, None, None
            # The operator judged what came before; old violations do not count
            # toward the next repeat threshold.
            e.violations.clear()

    # -- reports --
    def _count_in_window(self, bucket: "OrderedDict[str, Deque[float]]", key: str,
                         now: float, window: float) -> Deque[float]:
        # This reporter's entries inside the window. Reporters with none left are
        # forgotten, least recently used first, so an unbounded stream of reporter
        # ids cannot grow the map past the reporters still inside the window.
        while bucket:
            first, first_q = next(iter(bucket.items()))
            if first == key:
                break
            _drop_older(first_q, now, window)
            if first_q:
                break
            del bucket[first]
        q = bucket.get(key)
        if q is None:
            q = bucket[key] = deque()
        bucket.move_to_end(key)
        _drop_older(q, now, window)
        return q

    def _reporter_ok(self, report: ViolationReport, now: float) -> Optional[str]:
        rec = report.reporter_record
        ref = self._registrars.get(rec.registrar_id)
        if ref is None:
            return "reporter_registrar_not_trusted"
        scheme, key = self._keys.resolve(ref)
        ok = _verify(scheme, key, rec.payload(), rec.sig)
        if ok is None:
            return "verification_unavailable"
        if ok is not True:
            return "reporter_record_invalid"
        if rec.agent_id != report.reporter_id or rec.status != ACTIVE:
            return "reporter_not_in_good_standing"
        record_end = rec.not_after
        if not (math.isfinite(record_end) and math.isfinite(now)):
            return "time_not_finite"
        if not (now < record_end):
            return "reporter_record_expired"
        if rec.registrar_id == self._id:
            mine = self._agents.get(rec.agent_id)
            if mine is None or mine.status != ACTIVE:
                return "reporter_not_in_good_standing"
        a_scheme, a_key = self._keys.resolve(rec.agent_key)
        ok = _verify(a_scheme, a_key, report.payload(), report.sig)
        if ok is None:
            return "verification_unavailable"
        if ok is not True:
            return "report_signature_invalid"
        return None

    def _rederive(self, env: Envelope) -> Tuple[Optional[str], bool]:
        # (kind, fault). The violation is re-derived from the offending message and
        # this registrar's own records alone; the reporter's verdict is not an input.
        rec = env.record
        scheme, key = self._keys.resolve(self._key)
        ok = _verify(scheme, key, rec.payload(), rec.sig)
        if ok is None:
            return None, True
        if ok is not True:
            return None, False
        e = self._agents.get(rec.agent_id)
        if e is None or rec.agent_id != env.sender_id:
            return None, False
        a_scheme, a_key = self._keys.resolve(rec.agent_key)
        ok = _verify(a_scheme, a_key, env.payload(), env.sig)
        if ok is None:
            return None, True
        if ok is not True:
            return None, False
        why, fault = _self_authorization(self._keys, rec)
        if fault:
            return None, True
        if why is not None:
            return Outcome.SELF_AUTHORIZED.value, False
        if rec.status != ACTIVE:
            return rec.status, False
        tolerance = self._policy.report_window_seconds
        sanction = self._status_throughout(e, env.sent_at - tolerance,
                                           env.sent_at + tolerance)
        if sanction is not None:
            return sanction, False
        if evaluate_scope(rec, env, True) is not None:
            return Outcome.OUT_OF_SCOPE.value, False
        return None, False

    def submit_report(self, report) -> ReportResult:
        with self._lock:
            try:
                return self._submit(report)
            except Exception:
                # A report that cannot be processed is refused; nothing half-done is
                # attributed to the reporter or to the agent it names.
                return ReportResult(False, "report_malformed")

    def _submit(self, report) -> ReportResult:
        if type(report) is not ViolationReport:
            return ReportResult(False, "not_a_report")
        try:
            now = self._begin()
        except Exception:
            return ReportResult(False, "clock_unreadable")
        problem = self._reporter_ok(report, now)
        if problem is not None:
            return ReportResult(False, problem)
        # Only the addressed recipient may report a message. A forwarded or
        # intercepted envelope is not the reporter's to file.
        if report.offending.recipient_id != report.reporter_id:
            return ReportResult(False, "reporter_is_not_the_recipient")
        policy = self._policy
        observed, window = report.observed_at, policy.report_window_seconds
        if not (math.isfinite(observed) and math.isfinite(now)
                and math.isfinite(window)):
            return ReportResult(False, "time_not_finite")
        if not (abs(now - observed) <= window):
            return ReportResult(False, "report_stale")
        replay = self._report_replay.check(report.reporter_id, report.nonce, now)
        if replay == "nonce_already_seen":
            return ReportResult(False, "report_replayed")
        if replay == "over_nonce_quota":
            return ReportResult(False, "reporter_flooding")
        if replay is not None:
            return ReportResult(False, replay)
        # Mute and rate come before the nonce is spent, so a muted or throttled
        # reporter only ever fills its own share.
        false_q = self._count_in_window(self._false, report.reporter_id, now, window)
        if not (len(false_q) < policy.false_report_limit):
            return ReportResult(False, "reporter_muted")
        recent = self._count_in_window(self._reports, report.reporter_id, now, window)
        if not (len(recent) < policy.max_reports_per_window):
            return ReportResult(False, "reporter_rate_limited")
        self._report_replay.add(report.reporter_id, report.nonce)
        recent.append(now)
        env = report.offending
        # Evidence has a shelf life. A late report is refused without counting
        # against the reporter: late is not false.
        sent, max_age = env.sent_at, policy.evidence_max_age_seconds
        if not (math.isfinite(sent) and math.isfinite(max_age)):
            return ReportResult(False, "time_not_finite")
        if not (abs(now - sent) <= max_age):
            return ReportResult(False, "evidence_out_of_window")
        # Another registrar's agent is that registrar's to judge. Not false either.
        if env.record.registrar_id != self._id:
            return ReportResult(False, "not_registered_here")
        found, fault = self._rederive(env)
        if fault:
            return ReportResult(False, "verification_unavailable")
        commitment = report_commitment(report)
        vid = env.content_digest()
        if found is None:
            if report.outcome in _VIOLATIONS:
                false_q.append(now)
                self._log.append({"event": "report_not_reproduced",
                                  "violation_id": vid, "report": commitment})
                return ReportResult(False, "violation_not_reproduced")
            # A status report the registrar's history does not support is not held
            # against the reporter: its revocation list may simply have been older.
            return ReportResult(False, "status_not_reproduced")
        e = self._agents[env.sender_id]
        if vid in e.seen:
            return ReportResult(True, "duplicate")
        if found in _SANCTIONS:
            # A sighting: the agent spoke while sanctioned. Its owner hears about it;
            # nothing escalates, because the sanction already stands. A sanctioned
            # agent that keeps talking is logged and relayed a bounded number of
            # times per window, however many receivers report it.
            _drop_older(e.sightings, now, window)
            if not (len(e.sightings) < policy.max_reports_per_window):
                return ReportResult(True, "sighting_not_relayed")
            e.sightings.append(now)
            e.seen[vid] = sent
            self._log.append({"event": "sighting", "agent_id": env.sender_id,
                              "status": found, "violation_id": vid,
                              "report": commitment})
            self._notify(env.sender_id, e, {
                "agent_id": env.sender_id, "sighting": found, "violation_id": vid,
                "action": env.action, "sent_at": env.sent_at,
                "reporter_id": report.reporter_id})
            return ReportResult(True, "sighting")
        e.seen[vid] = sent
        # A violation. Tighten first (deadline, repeat count), then tell the owner:
        # a relay that fails, or never returns, cannot undo a sanction.
        e.violations.append(now)
        self._log.append({"event": "violation", "agent_id": env.sender_id,
                          "kind": found, "violation_id": vid, "report": commitment})
        if e.status == ACTIVE:
            if e.ack_deadline is None:
                e.ack_deadline, e.ack_for = now + policy.ack_seconds, vid
            _drop_older(e.violations, now, policy.repeat_window_seconds)
            if not (len(e.violations) < policy.repeat_threshold):
                self._set_status(env.sender_id, SUSPENDED, "repeat_violations", now)
        self._notify(env.sender_id, e, {
            "agent_id": env.sender_id, "violation": found, "violation_id": vid,
            "action": env.action, "sent_at": env.sent_at,
            "reporter_id": report.reporter_id, "acknowledge_by": e.ack_deadline,
            "acknowledge_violation": e.ack_for})
        return ReportResult(True, found)

    def _notify(self, agent_id: str, e: _Entry, notice: dict) -> None:
        try:
            self._relay(e.contact, notice)
        except Exception:
            # The alert failed to go out. The deadline set above still runs, so
            # silence ends in suspension rather than in nothing.
            self._log.append({"event": "relay_failed", "agent_id": agent_id})

    # -- public log --
    def transparency_log(self) -> List[dict]:
        with self._lock:
            # A deadline that has passed is in the log a watcher reads, without
            # waiting for other traffic to apply it. With no readable clock the log
            # is still given out as it stands.
            try:
                self._begin()
            except Exception:
                pass
            return copy.deepcopy(self._log.chain)

    def signed_log_head(self) -> dict:
        # Length, final hash and time, signed. A hash chain alone cannot show that
        # entries were cut from the END; pinning a signed head can, as long as the
        # watcher keeps the longest head it has seen.
        with self._lock:
            now = self._begin()
            chain = self._log.chain
            head = {"type": "agent-registry-log-head/v2", "registrar_id": self._id,
                    "length": len(chain), "issued_at": now,
                    "hash": chain[-1]["hash"] if chain else HashChainLedger.GENESIS}
            return {**head, "sig": self._scheme.sign(self._secret, _canon(head))}

    def verify_log(self, entries: List[dict], head: dict, *,
                   min_length: int = 0) -> bool:
        with self._lock:
            try:
                if type(min_length) is not int or not math.isfinite(min_length):
                    return False
                if not (min_length >= 0):
                    return False
                body = {k: head[k] for k in ("type", "registrar_id", "length",
                                             "issued_at", "hash")}
                scheme, key = self._keys.resolve(self._key)
                if _verify(scheme, key, _canon(body), head.get("sig")) is not True:
                    return False
                if body["registrar_id"] != self._id:
                    return False
                length = body["length"]
                if type(length) is not int or not math.isfinite(length):
                    return False
                # An older genuine head verifies an older log: refuse one shorter
                # than what the caller has already seen.
                if not (length >= min_length):
                    return False
                if not isinstance(entries, list) or len(entries) != length:
                    return False
                last = entries[-1]["hash"] if entries else HashChainLedger.GENESIS
                if last != body["hash"]:
                    return False
                probe = HashChainLedger()
                probe._chain = entries
                return probe.verify() is True
            except Exception:
                return False
