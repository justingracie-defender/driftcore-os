#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Mutation harness for the agent registry: break one mechanism at a time and demand
that the check NAMED for that mechanism goes red.

Same rules as mutation_harness_protected_speech.py (000_AI_START_HERE §0h): every
mutation must apply exactly once; the suite runs with DRIFTCORE_KEEP_GOING=1 so every
red check is listed; a mutation counts only if a check whose label contains a named
substring is red AND that line is not a crash (the test marks a wrong exception
CRASHED, and the check after a setup step that crashed "CRASHED in setup"); a named
check red only by crashing is CAUGHT BY CRASH, red elsewhere only is CAUGHT ELSEWHERE,
and both are findings: a crash is not a result.

MASKED BY DESIGN, so run as COMPOUNDS (both layers removed at once). Each layer was
also run on its own (the handoff note says where the audit and its output are): a
layer that is caught alone is a mutation of its own below, and a compound names a
check that is red only with both of its layers removed:
  * a registration approval binds the owner key AND the scope signature (R23c);
  * the cooling-off is checked on the wall clock AND the monotonic clock (R24c;
    R24d removes the monotonic check alone, which a wall-clock step exposes);
  * a widening is dropped both when a sanction is set and when it falls due (R24e);
  * verify_log pins both the length and the final hash (R26c);
  * a checker keeps each registrar to a share of its tracked senders twice: in the
    replay guard (R28a, caught alone once the senders' rate windows have passed) and
    in the rate table (R31a, caught alone with long rate windows). While both hold a
    sender, either refuses, so R28f removes both;
  * every approval is pinned to ATTESTED twice: `_attested_principal` verifies only
    a plain copy of an exact HumanAttestation, and it passes
    attestation_required=True. The pin alone hides behind the copy; the copy alone
    is R32h; R32g removes both;
  * the approval check has three parts: the exact type (R32a, caught alone), the
    plain copy that is verified, and the principal taken from the copy. The last two
    each hide behind the type: once the type and every field are exact, nothing can
    answer differently between two reads on one thread. So each is removed together
    with the type (R32i, R32j).
R32f is not a compound: it puts back the whole check as it stood before the third
review, as a guard against that code coming back.
NOT RUN, and why:
  * register() and request_scope_change() refuse "scope_signed_by_agent" AFTER the
    owner-signature check; with distinct keys one signature cannot verify under
    both, so the owner check always fires first.
  * the registrar spends a report nonce only after the mute and rate checks; with
    per-reporter nonce stores, spending it earlier only fills the flooder's own.
  * "verify the object instead of its plain copy" and "name the principal from the
    object" with the exact type kept: neither is observable without a second thread
    racing the check. Each is run with the type loosened instead (R32i, R32j).

Usage:  python3 scripts/mutation_harness_agent_registry.py [path-to-repo]
"""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

REPO = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
MOD = "driftcore/network/agent_registry.py"
TEST = "test_agent_registry.py"
if not (REPO / MOD).exists():
    sys.exit(f"{REPO / MOD} not found; pass the repo root as the first argument")

ATTESTED_PRINCIPAL = """    plain = _plain_attestation(att)
    if plain is None:
        return None
    try:
        from driftcore.authority.human_identity import is_human
        ok = is_human(plain, action=action, attestation_required=True)
    except Exception:
        return None
    return plain.principal if ok is True else None"""

MUTATIONS = [
 # ---- untrusted-registrar-no-interaction ----
 ("R1a a record vouches for itself when its registrar is unknown",
  ("record issued by the agent itself: UNTRUSTED",), [(
  """        reg_ref = self._registrars.get(rec.registrar_id)
        if reg_ref is None:""",
  """        reg_ref = self._registrars.get(rec.registrar_id) or rec.agent_key
        if reg_ref is None:""")]),

 ("R1b the registrar's signature on the record not checked",
  ("record naming the trusted registrar but signed by the agent: INVALID",), [(
  """        if ok is not True:
            return self._deny(Outcome.INVALID, "record_signature_invalid", env)""",
  """        if False:
            return self._deny(Outcome.INVALID, "record_signature_invalid", env)""")]),

 # ---- agent-ids-are-namespaced ----
 ("R2n1 a record's agent id need not be in its registrar's namespace",
  ("a record whose agent id has no namespace",), [(
  """        if not _in_namespace(agent, reg):
            raise ValueError""",
  """        if False:
            raise ValueError""")]),

 ("R2n2 a registrar registers ids outside its namespace",
  ("a registrar will not register an id outside its namespace",), [(
  """            if not _in_namespace(agent_id, self._id):
                raise RegistrarRefused("agent_id_outside_namespace")""",
  """            if False:
                raise RegistrarRefused("agent_id_outside_namespace")""")]),

 ("R2n3 a registrar id may contain the separator",
  ("a registrar id containing the separator",), [(
  """    if "/" in plain:
        raise ValueError""",
  """    if False:
        raise ValueError""")]),

 # ---- self-authorized-no-interaction ----
 ("R2a Rule 0 skipped by the checker",
  ("owner key is the agent key (same id)",), [(
  """        # 4. Rule 0.
        why, fault = _self_authorization(self._keys, rec)""",
  """        # 4. Rule 0.
        why, fault = None, False""")]),

 ("R2b same key material under two ids treated as two keys",
  ("owner key is the agent key (different id, same material)",), [(
  """        return ka is not None and kb is not None and hmac.compare_digest(ka, kb)""",
  """        return False""")]),

 ("R2c a scope no owner signed accepted",
  ("scope signature that no owner made",), [(
  """    if by_owner is not True:
        return "scope_not_signed_by_owner", False""",
  """    if False:
        return "scope_not_signed_by_owner", False""")]),

 ("R2d an agent-signed scope not named as such",
  ("scope signed with the agent's own key",), [(
  """    if by_agent is True:
        return "scope_signed_by_agent", False""",
  """    if False:
        return "scope_signed_by_agent", False""")]),

 # ---- symmetric-needs-literal-opt-in ----
 ("R3a a truthy allow_symmetric accepted",
  ("allow_symmetric=1: nothing verifies",), [(
  """        self._allow_symmetric = allow_symmetric is True""",
  """        self._allow_symmetric = bool(allow_symmetric)""")]),

 ("R3b a symmetric key published in a record is used",
  ("record publishing a symmetric secret: its key is never used",
   "registrar refuses to publish symmetric key material"), [(
  """            if not self._allow_symmetric or ref.public is not None:
                return None, None
            key = self._sym.get(ref.key_id)""",
  """            if not self._allow_symmetric:
                return None, None
            key = ref.public or self._sym.get(ref.key_id)""")]),

 # ---- verifier-must-say-true / verification-faults-are-not-findings ----
 ("R4a a truthy verifier answer accepted",
  ("verifier answering 1: refused",), [(
  """    if answer is True:
        return True
    if answer is False:
        return False
    return None""",
  """    return True if answer else False""")]),

 ("R4b a verifier fault read as 'invalid signature'",
  ("HSM down at the receiver: INVALID, never SELF_AUTHORIZED",), [(
  """    except Exception:
        return None
    if answer is True:""",
  """    except Exception:
        return False
    if answer is True:""")]),

 ("R4c a Rule 0 fault read as a finding",
  ("HSM down at the receiver: INVALID, never SELF_AUTHORIZED",), [(
  """    if by_owner is None:
        return None, True""",
  """    if by_owner is None:
        return "scope_not_signed_by_owner", False""")]),

 ("R4d an unverifiable report held against the reporter",
  ("nothing was held against the reporter",), [(
  """        if fault:
            return ReportResult(False, "verification_unavailable")""",
  """        if fault:
            false_q.append(now)
            return ReportResult(False, "verification_unavailable")""")]),

 # ---- out-of-scope-refused-and-reportable ----
 ("R5a undeclared actions allowed",
  ("undeclared action: OUT_OF_SCOPE",), [(
  """    if not record.scope.covers_action(envelope.action):
        return "action_outside_scope\"""",
  """    if False:
        return "action_outside_scope\"""")]),

 ("R5b any recipient allowed",
  ("recipient not in the signed counterparties",), [(
  """    if not record.scope.allows_recipient(envelope.recipient_id, recipient_registered):""",
  """    if False:""")]),

 ("R5c the scope's end ignored",
  ("message after the scope's end",), [(
  """    if not (sent_at <= scope_end):
        return "scope_expired\"""",
  """    if False:
        return "scope_expired\"""")]),

 ("R5d 'any registered agent' reaches anyone",
  ("'any registered agent' does not reach an unregistered receiver",), [(
  """        return ANY_REGISTERED in self.counterparties and recipient_registered is True""",
  """        return ANY_REGISTERED in self.counterparties""")]),

 ("R5e out of scope is not reportable",
  ("undeclared action: OUT_OF_SCOPE, reportable",), [(
  """_REPORTABLE = frozenset({Outcome.SELF_AUTHORIZED, Outcome.SUSPENDED,
                         Outcome.REVOKED, Outcome.OUT_OF_SCOPE})""",
  """_REPORTABLE = frozenset({Outcome.SELF_AUTHORIZED, Outcome.SUSPENDED,
                         Outcome.REVOKED})""")]),

 # ---- replay-and-skew-refused / reportable-only-when-fresh ----
 ("R6a replayed nonces accepted",
  ("the same message again: STALE",), [(
  """        if replay is not None:
            return self._deny(Outcome.STALE, replay, env)""",
  """        if False:
            return self._deny(Outcome.STALE, replay, env)""")]),

 ("R6b no freshness window",
  ("two minutes old with one minute skew",), [(
  """        if not (abs(now - sent_at) <= skew):""",
  """        if False:""")]),

 ("R6c a clock running backwards not detected",
  ("clock running backwards past the tolerance",), [(
  """        if not (now >= high - tolerance):
            return "clock_went_backwards\"""",
  """        if False:
            return "clock_went_backwards\"""")]),

 ("R6d nonces kept only two skews (a tolerated step back revives them)",
  ("a replay after a tolerated 5 s step back is still refused",), [(
  """        self._horizon = 2.0 * self._skew + self._tolerance""",
  """        self._horizon = 2.0 * self._skew""")]),

 ("R6e revocation judged before freshness (the v1 order)",
  ("a replay after the sender was revoked: STALE, not REVOKED",), [(
  """        # 3. Addressed here, fresh, and first seen.""",
  """        rl0, _p0 = self._fresh_revocations(rec.registrar_id, now)
        if rl0 is not None and rec.agent_id in rl0.revoked:
            return self._deny(Outcome.REVOKED, "agent_revoked", env, True)
        # 3. Addressed here, fresh, and first seen.""")]),

 # ---- flooding-stays-with-the-flooder ----
 ("R7a no per-sender nonce quota",
  ("past its quota agent:a is RATE_LIMITED",), [(
  """        if not (len(seen) < self._limit):
            return "over_nonce_quota\"""",
  """        if False:
            return "over_nonce_quota\"""")]),

 ("R7b one nonce store shared by every sender",
  ("agent:c's message is untouched by agent:a's flood",), [(
  """        cutoff = high - horizon
        seen = self._keys.get(key)""",
  """        cutoff = high - horizon
        key = "*"
        seen = self._keys.get(key)"""), (
  """    def add(self, key: str, nonce: str) -> None:
        seen = self._keys.get(key)""",
  """    def add(self, key: str, nonce: str) -> None:
        key = "*"
        seen = self._keys.get(key)""")]),

 # ---- wrong-recipient-refused ----
 ("R8 messages for someone else accepted",
  ("a message for agent:b delivered to agent:c",), [(
  """        if env.recipient_id != self._self_id:""",
  """        if False:""")]),

 # ---- revocation-fail-closed / revocation-no-rollback ----
 ("R9a no revocation list means nothing is revoked",
  ("source raises: REVOCATION_UNAVAILABLE",), [(
  """        if rl is None:
            return self._deny(Outcome.REVOCATION_UNAVAILABLE, problem, env, True)""",
  """        if rl is None:
            rl = RevocationList(rec.registrar_id, 1, now, frozenset(), frozenset())""")]),

 ("R9b a stale list believed",
  ("a list older than the maximum age",), [(
  """        if not (now - issued <= max_age):""",
  """        if False:""")]),

 ("R9c a list from the future believed",
  ("a list dated in the future",), [(
  """        if not (issued <= now + skew):
            return None, "revocation_from_future\"""",
  """        if False:
            return None, "revocation_from_future\"""")]),

 ("R9d the list's signature not checked",
  ("bad signature: REVOCATION_UNAVAILABLE",), [(
  """        if ok is not True:
            return None, "revocation_signature_invalid\"""",
  """        if False:
            return None, "revocation_signature_invalid\"""")]),

 ("R9e a revocation-list subclass accepted",
  ("a revocation-list subclass replaying a genuine signature: refused",), [(
  """        if type(rl) is not RevocationList or rl.registrar_id != registrar_id:""",
  """        if not isinstance(rl, RevocationList) or rl.registrar_id != registrar_id:""")]),

 ("R9f an older list accepted",
  ("an older list that no longer names it",), [(
  """        if not (serial >= seen):""",
  """        if False:""")]),

 # ---- narrowing-reaches-receivers ----
 ("R10a the scope floor ignored by receivers",
  ("the pre-narrowing record is refused at once",), [(
  """            if not (version >= floor):""",
  """            if False:""")]),

 ("R10b floors never published",
  ("the pre-narrowing record is refused at once",), [(
  """                if math.isfinite(until) and math.isfinite(now) and now < until:
                    floors[a] = version""",
  """                if False:
                    floors[a] = version""")]),

 ("R10c a narrowing sets no floor",
  ("the pre-narrowing record is refused at once",), [(
  """                e.floor = (new_version, now + self._policy.record_ttl_seconds)""",
  """                pass""")]),

 ("R10d scope versions need not go up",
  ("replaying the old signed scope cannot undo it",), [(
  """            if not (new_version > current):
                raise RegistrarRefused("scope_version_not_newer")""",
  """            if False:
                raise RegistrarRefused("scope_version_not_newer")""")]),

 ("R10e a scope signature not bound to the agent key",
  ("a scope signed for another agent key does not apply to this one",), [(
  """                   "agent_key": agent_key.to_dict(), "owner_key": owner_key.to_dict(),
                   "scope": scope.to_dict()})""",
  """                   "owner_key": owner_key.to_dict(),
                   "scope": scope.to_dict()})""")]),

 # ---- gateway-exit-check ----
 ("R11a the gateway sends out-of-scope messages",
  ("gateway refuses {'action': 'purchase'}",), [(
  """            problem = evaluate_scope(rec, env, registered)
            if problem is not None:
                raise GatewayRefused(problem)""",
  """            problem = None
            if problem is not None:
                raise GatewayRefused(problem)""")]),

 ("R11b the gateway ignores the signed rate",
  ("gateway refuses past the signed rate",), [(
  """            if not (len(self._sent) < rec.scope.max_messages):""",
  """            if False:""")]),

 ("R11c the gateway sends on an expired record",
  ("gateway refuses once its record has expired",), [(
  """        if not (now < record_end):
            raise GatewayRefused("record_expired")""",
  """        if False:
            raise GatewayRefused("record_expired")""")]),

 ("R11d the gateway sends while not active",
  ("gateway refuses while its record is not active",), [(
  """        if rec.status != ACTIVE:
            raise GatewayRefused("record_not_active")""",
  """        if False:
            raise GatewayRefused("record_not_active")""")]),

 ("R11e a failed registration lookup counts as registered",
  ("registration lookup failing",), [(
  """            except Exception:
                registered = False""",
  """            except Exception:
                registered = True""")]),

 ("R11f the gateway reads a broken clock without refusing",
  ("gateway clock nan: refused as unreadable",), [(
  """    def _now(self) -> float:
        try:
            return _read_clock(self._clock)
        except Exception:
            raise GatewayRefused("clock_unreadable") from None""",
  """    def _now(self) -> float:
        return self._clock()""")]),

 # ---- receiver-decides-its-own-access / refused-body-withheld ----
 ("R12a the receiver's policy ignored",
  ("inside the sender's scope but not granted by the receiver",), [(
  """        if policy.allows(env.sender_id, env.action) is not True:
            return "not_granted_by_receiver\"""",
  """        if False:
            return "not_granted_by_receiver\"""")]),

 ("R12b an unreadable receiver policy lets messages in",
  ("a receiver policy source that raises",), [(
  """        except Exception:
            return "receiver_policy_unavailable"
        if type(policy) is not ReceiverPolicy:
            return "receiver_policy_unavailable\"""",
  """        except Exception:
            return None
        if type(policy) is not ReceiverPolicy:
            return None""")]),

 ("R12c a receiver's refusal made reportable",
  ("not granted by the receiver: refused, not reportable",), [(
  """_REPORTABLE = frozenset({Outcome.SELF_AUTHORIZED, Outcome.SUSPENDED,
                         Outcome.REVOKED, Outcome.OUT_OF_SCOPE})""",
  """_REPORTABLE = frozenset({Outcome.SELF_AUTHORIZED, Outcome.SUSPENDED,
                         Outcome.REVOKED, Outcome.OUT_OF_SCOPE,
                         Outcome.RECEIVER_REFUSED})""")]),

 ("R12d the receiver's policy checked before the sender's scope (hides violations)",
  ("outside the sender's own scope: still OUT_OF_SCOPE and reportable",
   "undeclared action: OUT_OF_SCOPE, reportable"), [(
  """        problem = evaluate_scope(rec, env, self._self_registered)
        if problem is not None:
            return self._deny(Outcome.OUT_OF_SCOPE, problem, env, True)""",
  """        refusal = self._receiver_refusal(env)
        if refusal is not None:
            return self._deny(Outcome.RECEIVER_REFUSED, refusal, env, True)
        problem = evaluate_scope(rec, env, self._self_registered)
        if problem is not None:
            return self._deny(Outcome.OUT_OF_SCOPE, problem, env, True)""")]),

 ("R12e a grant to one sender covers every sender",
  ("a grant to another sender does not cover this one",
   "a grant to reg:home's agent:a does not admit reg:other's agent:a"), [(
  """        for key in (sender_id, ANY_REGISTERED):""",
  """        for key in list(self.grants):""")]),

 ("R12f a checker built without a receiver policy welcomes everyone",
  ("refused at construction: no receiver policy",), [(
  """        else:
            raise ValueError("a receiver_policy (or a callable returning one) is required")""",
  """        else:
            self._receiver_policy = lambda: ReceiverPolicy(
                {ANY_REGISTERED: frozenset({"chat"})})""")]),

 ("R13 admit() hands over every body",
  ("body withheld",), [(
  """        if verdict.outcome is Outcome.ACCEPTED:
            return verdict, envelope.body
        return verdict, None""",
  """        return verdict, getattr(envelope, "body", None)""")]),

 # ---- malformed-input-refuses ----
 ("R14a lone surrogates accepted",
  ("refused at construction: a nonce with a lone surrogate",), [(
  """    try:
        plain.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError(f"{what} is not valid Unicode") from None""",
  """    pass""")]),

 ("R14b one string accepted as a collection",
  ("refused at construction: actions given as one string",), [(
  """    if isinstance(values, (str, bytes, bytearray, Mapping)):
        raise ValueError""",
  """    if False:
        raise ValueError""")]),

 ("R14c a huge int raises OverflowError instead of ValueError",
  ("scope end=10**400 refused at construction",), [(
  """    except (OverflowError, ValueError, TypeError):
        raise ValueError(f"{what} must be a finite number") from None""",
  """    except (ValueError, TypeError):
        raise ValueError(f"{what} must be a finite number") from None""")]),

 ("R14d a record subclass accepted inside an envelope",
  ("refused at construction: a record subclass inside an envelope",), [(
  """        if type(self.record) is not RegistryRecord:""",
  """        if not isinstance(self.record, RegistryRecord):""")]),

 ("R14e a str subclass kept as given",
  ("a str subclass is kept only as a plain copy",), [(
  """    plain = str.__str__(value)""",
  """    plain = value""")]),

 ("R14f serials capped at ten million again (the registrar halts)",
  ("control: a serial of 2**62 is fine",), [(
  """        object.__setattr__(self, "registrar_id", reg)
        object.__setattr__(self, "serial", _serial(self.serial, "serial"))""",
  """        object.__setattr__(self, "registrar_id", reg)
        object.__setattr__(self, "serial", _count(self.serial, "serial"))""")]),

 ("R14g serials not capped",
  ("refused at construction: a serial past 2**63 - 1",), [(
  """    if not (0 < value <= _SERIAL_MAX):""",
  """    if not (0 < value):""")]),

 ("R14h check() lets an internal failure escape",
  ("a check that fails inside answers INVALID instead of raising",), [(
  """            except Exception:
                # A check that cannot complete refuses""",
  """            except KeyError:
                # A check that cannot complete refuses""")]),

 ("R14i submit_report() lets an internal failure escape",
  ("a report that cannot be processed is refused instead of raising",), [(
  """            except Exception:
                # A report that cannot be processed is refused""",
  """            except KeyError:
                # A report that cannot be processed is refused""")]),

 ("R14j register() commits before signing (half-registered on failure)",
  ("a registration that failed to sign left nothing behind",), [(
  """            record = self._sign_record(agent_id, entry, now)
            # Loosening (a new agent may act): record first, then commit.""",
  """            self._agents[agent_id] = entry
            record = self._sign_record(agent_id, entry, now)
            # Loosening (a new agent may act): record first, then commit.""")]),

 # ---- report-is-re-derived ----
 ("R15a the report's own outcome believed",
  ("a signed report about an in-scope message is rejected",), [(
  """        found, fault = self._rederive(env)""",
  """        found, fault = report.outcome, False""")]),

 ("R15b the offending message's signature not re-checked",
  ("an offending message edited after signing proves nothing",), [(
  """        if ok is not True:
            return None, False
        why, fault = _self_authorization(self._keys, rec)""",
  """        if False:
            return None, False
        why, fault = _self_authorization(self._keys, rec)""")]),

 ("R15c anyone may report a message",
  ("only the addressed recipient may report a message",), [(
  """        if report.offending.recipient_id != report.reporter_id:""",
  """        if False:""")]),

 ("R15d the gateway signs a report for anything",
  ("gateway will not sign a report for an accepted message",), [(
  """            if type(verdict) is not Verdict or not verdict.reportable:""",
  """            if type(verdict) is not Verdict:""")]),

 # ---- status-reports-are-sightings ----
 ("R16s1 a sighting escalates like a violation",
  ("the report is accepted as a sighting", "nothing escalates"), [(
  """        if found in _SANCTIONS:""",
  """        if False:""")]),

 ("R16s2 an unreproduced status report counted as false",
  ("were not held against the reporter",
   "its honest report is refused without counting against it"), [(
  """            if report.outcome in _VIOLATIONS:
                false_q.append(now)""",
  """            if True:
                false_q.append(now)""")]),

 ("R16s3 status judged at one instant (clock lag frames an honest agent)",
  ("clock lag across a reinstatement, report 1: not a sighting",), [(
  """        sanction = self._status_throughout(e, env.sent_at - tolerance,
                                           env.sent_at + tolerance)""",
  """        sanction = self._status_throughout(e, env.sent_at, env.sent_at)""")]),

 # ---- false-reports-counted ----
 ("R17a false reports not counted",
  ("at the limit, even a true report from this reporter is refused",), [(
  """            if report.outcome in _VIOLATIONS:
                false_q.append(now)""",
  """            if report.outcome in _VIOLATIONS:
                pass""")]),

 ("R17b the false-report limit not enforced",
  ("at the limit, even a true report from this reporter is refused",), [(
  """        if not (len(false_q) < policy.false_report_limit):""",
  """        if False:""")]),

 ("R17c a report about another registrar's agent counted as false",
  ("a report about another registrar's agent 1: refused, not counted",), [(
  """        if env.record.registrar_id != self._id:
            return ReportResult(False, "not_registered_here")""",
  """        if False:
            return ReportResult(False, "not_registered_here")""")]),

 # ---- report-evidence-is-bounded ----
 ("R18a no evidence window",
  ("late report 1 about a message older than the window: refused",), [(
  """        if not (abs(now - sent) <= max_age):
            return ReportResult(False, "evidence_out_of_window")""",
  """        if False:
            return ReportResult(False, "evidence_out_of_window")""")]),

 ("R18b a late report counted as a false one",
  ("late reports did not count against the reporter",), [(
  """            return ReportResult(False, "evidence_out_of_window")""",
  """            false_q.append(now)
            return ReportResult(False, "evidence_out_of_window")""")]),

 ("R18c duplicate memory never pruned",
  ("a digest is dropped once its message can no longer be reported",), [(
  """            self._prune_seen(e, now)""",
  """            pass""")]),

 ("R18d duplicate memory pruned too eagerly",
  ("the same message reported again is a duplicate",), [(
  """            if sent < cutoff:
                stale.append(digest)""",
  """            if True:
                stale.append(digest)""")]),

 # ---- owner-contact-stays-private ----
 ("R19a the record carries the contact instead of the relay handle",
  ("contact absent from records",), [(
  """                             e.owner_key, e.scope, e.scope_sig, e.relay_handle,""",
  """                             e.owner_key, e.scope, e.scope_sig, e.contact,""")]),

 ("R19b the public log carries the contact",
  ("contact absent from records",), [(
  """                              "relay": handle})""",
  """                              "relay": handle, "contact": contact})""")]),

 # ---- silence-suspends ----
 ("R20a the acknowledgement deadline never enforced",
  ("deadline passed with no acknowledgement: suspended",), [(
  """                if not math.isfinite(deadline) or not (now < deadline):""",
  """                if False:""")]),

 ("R20b no deadline set on a violation",
  ("deadline passed with no acknowledgement: suspended",), [(
  """                e.ack_deadline, e.ack_for = now + policy.ack_seconds, vid""",
  """                pass""")]),

 ("R20c the repeat threshold ignored",
  ("third violation in the window: suspended at once",), [(
  """            if not (len(e.violations) < policy.repeat_threshold):""",
  """            if False:""")]),

 ("R20d anyone attested may acknowledge",
  ("only the owner can acknowledge",), [(
  """            if who is None or who != e.owner_principal:
                raise RegistrarRefused("acknowledgement_needs_the_attested_owner")""",
  """            if who is None:
                raise RegistrarRefused("acknowledgement_needs_the_attested_owner")""")]),

 # ---- sanctions-apply-first ----
 ("R21a an acknowledgement does not apply due sanctions first",
  ("an acknowledgement after the deadline, with nothing run in between, is too late",), [(
  """            self._begin()
            e = self._entry(agent_id)
            if e.ack_deadline is None or e.ack_for is None:""",
  """            e = self._entry(agent_id)
            if e.ack_deadline is None or e.ack_for is None:""")]),

 ("R21b a due widening applied before a passed deadline",
  ("a deadline that passed before the widening fell due wins",), [(
  """            deadline = e.ack_deadline
            if deadline is not None and e.status == ACTIVE:
                # A non-finite deadline can never pass, so it counts as passed.
                if not math.isfinite(deadline) or not (now < deadline):
                    self._set_status(agent_id, SUSPENDED, "unacknowledged_violation", now)
            p = e.pending""",
  """            p = e.pending"""), (
  """                    e.floor = (p.scope.version, now + self._policy.record_ttl_seconds)
            self._prune_seen(e, now)""",
  """                    e.floor = (p.scope.version, now + self._policy.record_ttl_seconds)
            deadline = e.ack_deadline
            if deadline is not None and e.status == ACTIVE:
                if not math.isfinite(deadline) or not (now < deadline):
                    self._set_status(agent_id, SUSPENDED, "unacknowledged_violation", now)
            self._prune_seen(e, now)""")]),

 ("R21c the owner notified before the deadline is set",
  ("the deadline is set before the owner is notified",), [(
  """        e.violations.append(now)
        self._log.append({"event": "violation\"""",
  """        e.violations.append(now)
        self._notify(env.sender_id, e, {"agent_id": env.sender_id, "violation": found})
        self._log.append({"event": "violation\"""")]),

 # ---- sanctioned-party-cannot-lift ----
 ("R22a an operator may reinstate their own agent",
  ("an operator who owns the agent cannot reinstate it either",), [(
  """            if who is None or who not in self._operators or who == e.owner_principal:""",
  """            if who is None or who not in self._operators:""")]),

 ("R22b a non-operator may reinstate",
  ("bob (not an operator) cannot reinstate",), [(
  """            if who is None or who not in self._operators or who == e.owner_principal:""",
  """            if who is None or who == e.owner_principal:""")]),

 ("R22c old violations still count after a reinstatement",
  ("reinstatement starts the repeat count afresh",), [(
  """            e.violations.clear()""",
  """            pass""")]),

 # ---- approvals-bind-content ----
 ("R23a widening approvals name only the agent",
  ("the second human's approval of a different scope does not count",), [(
  """    return f"{WIDEN_ACTION}/{agent_id}/" + scope_commitment(agent_id, new_scope,
                                                            new_scope_sig)""",
  """    return f"{WIDEN_ACTION}/{agent_id}\"""")]),

 ("R23b an approver cannot withdraw",
  ("an approver can withdraw",), [(
  """                                   or who in p.approvers):""",
  """                                   ):""")]),

 ("R23c COMPOUND: a registration approval binds neither the owner key nor the scope signature",
  ("an owner's approval cannot be spent on an owner key she never named",), [(
  """                           "owner_key": owner_key.to_dict(), "scope": scope.to_dict(),
                           "scope_sig": scope_sig}))""",
  """                           "scope": scope.to_dict()}))""")]),

 ("R23d acknowledgements name only the agent",
  ("an acknowledgement naming another violation is refused",), [(
  """    return f"{ACK_ACTION}/{agent_id}/{violation_id}\"""",
  """    return f"{ACK_ACTION}/{agent_id}\"""")]),

 ("R23e reinstatements name only the agent",
  ("a reinstatement naming an earlier sanction is refused",), [(
  """    return f"{REINSTATE_ACTION}/{agent_id}/{sanction_id}\"""",
  """    return f"{REINSTATE_ACTION}/{agent_id}\"""")]),

 ("R23f attestations verified against their own action",
  ("refused: an attestation for another agent",), [(
  """        ok = is_human(plain, action=action, attestation_required=True)""",
  """        ok = is_human(plain, action=plain.action, attestation_required=True)""")]),

 # ---- widening-two-humans-cooling-off ----
 ("R24a one human is enough to widen",
  ("refused: owner alone",), [(
  """            if len(principals) < 2 or e.owner_principal not in principals:""",
  """            if len(principals) < 1 or e.owner_principal not in principals:""")]),

 ("R24b the owner need not be one of the two",
  ("refused: two humans without the owner",), [(
  """            if len(principals) < 2 or e.owner_principal not in principals:""",
  """            if len(principals) < 2:""")]),

 ("R24c COMPOUND: no cooling-off on either clock",
  ("during cooling-off the old scope still rules",), [(
  """            effective_at = now + self._policy.cooling_off_seconds""",
  """            effective_at = now"""), (
  """        return (not (now < effective_at)) and (not (mono - started < cooling))""",
  """        return not (now < effective_at)""")]),

 ("R24d cooling-off measured on the wall clock alone",
  ("a wall clock stepped forward a day does not land a widening",), [(
  """        return (not (now < effective_at)) and (not (mono - started < cooling))""",
  """        return not (now < effective_at)""")]),

 ("R24e COMPOUND: a widening lands during a sanction",
  ("a widening approved before a sanction does not land during it",), [(
  """                if e.status != ACTIVE:
                    # A widening approved before a sanction must not land during it.""",
  """                if False:
                    # A widening approved before a sanction must not land during it."""), (
  """        if status != ACTIVE:
            self._drop_pending(agent_id, e, "agent_not_active")""",
  """        if False:
            self._drop_pending(agent_id, e, "agent_not_active")""")]),

 ("R24f every change treated as a narrowing",
  ("refused: owner alone",), [(
  """            if new_scope.is_within(e.scope):""",
  """            if True:""")]),

 ("R24g a named counterparty counted as narrower than @registered (v1)",
  ("a named counterparty is not narrower than any registered agent",), [(
  """        if not named.issubset(other.counterparties - {ANY_REGISTERED}):
            return False""",
  """        if ANY_REGISTERED not in other.counterparties \\
                and not named.issubset(other.counterparties):
            return False""")]),

 ("R24h a narrowing leaves an earlier pending widening in place",
  ("a later narrowing ends an earlier pending widening",), [(
  """                self._drop_pending(agent_id, e, "superseded_by_narrowing")""",
  """                pass""")]),

 # ---- registration-refuses-self-authorization / keys-are-never-reused ----
 ("R25a registration accepts owner key == agent key",
  ("refused: owner key equal to agent key",), [(
  """            if self._keys.same_material(agent_key, owner_key):
                raise RegistrarRefused("owner_key_is_agent_key")""",
  """            if False:
                raise RegistrarRefused("owner_key_is_agent_key")""")]),

 ("R25b registration without an attested owner",
  ("refused: a bare name instead of an attestation",), [(
  """            if principal is None:
                raise RegistrarRefused("owner_not_attested_human")""",
  """            if False:
                raise RegistrarRefused("owner_not_attested_human")""")]),

 ("R25c keys may be reused",
  ("a revoked agent's key cannot come back under a new name",), [(
  """                if self._keys.same_material(agent_key, other.agent_key) \\
                        or self._keys.same_material(agent_key, other.owner_key) \\
                        or self._keys.same_material(owner_key, other.agent_key):""",
  """                if False:""")]),

 ("R25d only agent keys compared with agent keys",
  ("another agent's key cannot be anyone's owner key",), [(
  """                if self._keys.same_material(agent_key, other.agent_key) \\
                        or self._keys.same_material(agent_key, other.owner_key) \\
                        or self._keys.same_material(owner_key, other.agent_key):""",
  """                if self._keys.same_material(agent_key, other.agent_key):""")]),

 # ---- log-detects-edits / log-publishes-commitments ----
 ("R26a the chain itself not verified",
  ("an edited entry fails",), [(
  """                return probe.verify() is True""",
  """                return True""")]),

 ("R26b the head's signature not checked",
  ("a head edited to match a truncated log fails its signature",), [(
  """                if _verify(scheme, key, _canon(body), head.get("sig")) is not True:
                    return False""",
  """                if False:
                    return False""")]),

 ("R26c COMPOUND: neither the pinned length nor the pinned hash checked",
  ("a removed LAST entry fails",), [(
  """                if not isinstance(entries, list) or len(entries) != length:""",
  """                if not isinstance(entries, list):"""), (
  """                if last != body["hash"]:""",
  """                if False:""")]),

 ("R26d a stale head accepted by a watcher that knows better",
  ("but not for a watcher that has already seen a longer head",), [(
  """                if not (length >= min_length):
                    return False""",
  """                if False:
                    return False""")]),

 ("R26e the public log carries the scope itself",
  ("no action or counterparty appears in the public log",), [(
  """                              "scope_commitment": scope_commitment(agent_id, scope,
                                                                   scope_sig),""",
  """                              "scope_commitment": scope_commitment(agent_id, scope,
                                                                   scope_sig),
                              "scope": scope.to_dict(),""")]),

 ("R26f the approvers named in the public log",
  ("the humans who approved the widening are not named",), [(
  """                              "approvals": len(principals)})""",
  """                              "approvals": len(principals),
                              "approved_by": sorted(principals)})""")]),

 ("R26g a commitment anyone can recompute from a guessed scope",
  ("a guessed scope without its signature does not match",), [(
  """                           "agent_id": agent_id, "scope": scope.to_dict(),
                           "scope_sig": scope_sig}))""",
  """                           "agent_id": agent_id, "scope": scope.to_dict()}))""")]),

 ("R26h the reporter named in the public log",
  ("report entries never name the reporter",), [(
  """                          "kind": found, "violation_id": vid, "report": commitment})""",
  """                          "kind": found, "violation_id": vid, "report": commitment,
                          "reporter_id": report.reporter_id})""")]),

 # ---- non-finite-refused ----
 ("R27a non-finite numbers accepted by _finite",
  ("scope end=nan refused at construction",), [(
  """    if not math.isfinite(value):
        raise ValueError(f"{what} must be a finite number")""",
  """    if False:
        raise ValueError(f"{what} must be a finite number")""")]),

 ("R27b a non-finite clock believed by the checker",
  ("checker clock nan: refused as unreadable",), [(
  """    now = clock()
    return _finite(now, "clock reading")""",
  """    now = clock()
    return float(now)""")]),

 ("R27c a record's times taken without a finiteness check",
  ("record not_after=nan refused at construction",), [(
  """        object.__setattr__(self, "issued_at", _finite(self.issued_at, "issued_at"))
        object.__setattr__(self, "not_after", _finite(self.not_after, "not_after"))""",
  """        object.__setattr__(self, "issued_at", float(self.issued_at))
        object.__setattr__(self, "not_after", float(self.not_after))""")]),

 # ---- flooding-stays-with-the-flooder: shares per registrar ----
 ("R28a the checker's replay guard gives every registrar the whole cap",
  ("a registrar whose senders' rate windows have passed is still held to its share",), [(
  """                                    self._max_senders, len(registrars))""",
  """                                    self._max_senders, 1)""")]),

 ("R28f COMPOUND: neither the replay guard nor the rate table keeps a registrar to a share",
  ("past its share, a registrar's next new agent is refused at this checker",), [(
  """                                    self._max_senders, len(registrars))""",
  """                                    self._max_senders, 1)"""), (
  """        self._rates = _RateTable(self._max_senders, len(registrars))""",
  """        self._rates = _RateTable(self._max_senders, 1)""")]),

 ("R28b the registrar gives every registrar the whole reporter cap",
  ("past its share, a peer registrar's next new reporter is refused",), [(
  """            _count(max_tracked_reporters, "max_tracked_reporters"),
            len(registrars))""",
  """            _count(max_tracked_reporters, "max_tracked_reporters"),
            1)""")]),

 ("R28c a registrar's share checked only once the whole cap is full",
  ("past its share, a registrar's next new agent is refused at this checker",
   "past its share, a peer registrar's next new reporter is refused"), [(
  """            if not (len(self._keys) < self._max_keys) or not (held < share):""",
  """            if not (len(self._keys) < self._max_keys):""")]),

 ("R28d an evicted sender still counts against its registrar's share",
  ("a registrar's share comes back once its agents have gone quiet",), [(
  """            left = self._per_registrar.get(group, 1) - 1""",
  """            left = self._per_registrar.get(group, 1)""")]),

 # ---- report-evidence-is-bounded / status-reports-are-sightings ----
 ("R29a reporters' counts never forgotten (the v2 map)",
  ("a reporter's counts are forgotten once nothing of them is left in the window",), [(
  """        while bucket:
            first, first_q = next(iter(bucket.items()))
            if first == key:
                break
            _drop_older(first_q, now, window)
            if first_q:
                break
            del bucket[first]""",
  """        pass""")]),

 ("R29b sightings of one agent relayed without limit",
  ("a revoked agent that keeps talking is relayed at most",
   "the capped sighting is neither relayed nor logged"), [(
  """            if not (len(e.sightings) < policy.max_reports_per_window):
                return ReportResult(True, "sighting_not_relayed")""",
  """            if False:
                return ReportResult(True, "sighting_not_relayed")""")]),

 ("R29c the sighting cap never resets",
  ("control: in the next window the owner hears about it again",), [(
  """            _drop_older(e.sightings, now, window)""",
  """            pass""")]),

 # ---- the gateway refuses, it does not raise ----
 ("R30a a malformed request escapes the gateway as a stray error",
  ("a malformed recipient: the gateway refuses it",
   "a body that is not valid Unicode: the gateway refuses it"), [(
  """            try:
                env = Envelope(self._agent_id, recipient_id, action, body,
                               self._nonce_fn(), now, rec)
            except Exception:
                raise GatewayRefused("malformed_request") from None""",
  """            env = Envelope(self._agent_id, recipient_id, action, body,
                           self._nonce_fn(), now, rec)""")]),

 ("R30b a failing signer escapes the gateway as a stray error",
  ("a signer that fails: the gateway refuses",), [(
  """            try:
                sealed = Envelope(env.sender_id, env.recipient_id, env.action, env.body,
                                  env.nonce, env.sent_at, rec,
                                  self._scheme.sign(self._secret, env.payload()))
            except Exception:
                raise GatewayRefused("signing_failed") from None""",
  """            sealed = Envelope(env.sender_id, env.recipient_id, env.action, env.body,
                              env.nonce, env.sent_at, rec,
                              self._scheme.sign(self._secret, env.payload()))""")]),

 ("R30c a rate slot spent before the signature is obtained",
  ("failed signing spends no rate slot",), [(
  """            try:
                sealed = Envelope(env.sender_id, env.recipient_id, env.action, env.body,
                                  env.nonce, env.sent_at, rec,
                                  self._scheme.sign(self._secret, env.payload()))
            except Exception:
                raise GatewayRefused("signing_failed") from None
            self._sent.append(now)
            return sealed""",
  """            self._sent.append(now)
            try:
                sealed = Envelope(env.sender_id, env.recipient_id, env.action, env.body,
                                  env.nonce, env.sent_at, rec,
                                  self._scheme.sign(self._secret, env.payload()))
            except Exception:
                raise GatewayRefused("signing_failed") from None
            return sealed""")]),

 ("R30d the sealed envelope built outside the refusal (the v2 code)",
  ("a signer returning bytes: the gateway refuses",), [(
  """            try:
                sealed = Envelope(env.sender_id, env.recipient_id, env.action, env.body,
                                  env.nonce, env.sent_at, rec,
                                  self._scheme.sign(self._secret, env.payload()))
            except Exception:
                raise GatewayRefused("signing_failed") from None
            self._sent.append(now)
            return sealed""",
  """            try:
                sig = self._scheme.sign(self._secret, env.payload())
            except Exception:
                raise GatewayRefused("signing_failed") from None
            self._sent.append(now)
            return Envelope(env.sender_id, env.recipient_id, env.action, env.body,
                            env.nonce, env.sent_at, rec, sig)""")]),

 ("R30e the signed report built outside the refusal (the v2 code)",
  ("sign_report with a signer returning bytes",), [(
  """                return ViolationReport(rep.reporter_id, rep.reporter_record,
                                       rep.offending, rep.outcome, rep.observed_at,
                                       rep.nonce,
                                       self._scheme.sign(self._secret, rep.payload()))
            except Exception:
                raise GatewayRefused("report_not_signable") from None""",
  """                sig = self._scheme.sign(self._secret, rep.payload())
            except Exception:
                raise GatewayRefused("report_not_signable") from None
            return ViolationReport(rep.reporter_id, rep.reporter_record,
                                   rep.offending, rep.outcome, rep.observed_at,
                                   rep.nonce, sig)""")]),

 # ---- flooding-stays-with-the-flooder: the replay guard's and the maps' order ----
 ("R28e the replay guard keeps insertion order, not use order",
  ("a registrar's share comes back while another registrar's agent keeps talking",), [(
  """        seen[nonce] = self._high
        self._keys.move_to_end(key)""",
  """        seen[nonce] = self._high""")]),

 ("R29d the reporter maps keep insertion order, not use order",
  ("a reporter who keeps reporting does not pin the others' counts",), [(
  """        bucket.move_to_end(key)
        _drop_older(q, now, window)""",
  """        _drop_older(q, now, window)""")]),

 # ---- the rate table ----
 ("R31a the rate table gives every registrar the whole table",
  ("is held to its share of the rate table",
   "another registrar's agent still gets its share of the rate table"), [(
  """            if not (held < share):
                return "too_many_senders_from_registrar"
            entry = [deque(), None, None]""",
  """            if False:
                return "too_many_senders_from_registrar"
            entry = [deque(), None, None]""")]),

 ("R31b a rate bucket per message (the unbounded v2 history)",
  ("a sender's rate history stays within 33 buckets",), [(
  """        if last is not None and not (last[1] <= now):
            last[2] += 1              # inside the newest bucket, or the clock stepped back""",
  """        if False:
            last[2] += 1              # inside the newest bucket, or the clock stepped back""")]),

 ("R31c a table smaller than the number of registrars rounded up to one slot each",
  ("a checker whose table is smaller than the number of registrars is refused",
   "a registrar whose reporter table is smaller than the number of registrars is refused"), [(
  """    if not (max_keys >= registrars):
        raise ValueError(f"{max_keys} tracked senders cannot give each of {registrars} "
                         f"registrars a share")
    return max_keys // registrars""",
  """    return max(1, max_keys // registrars)""")]),

 ("R31d quiet senders never leave the rate table",
  ("a registrar's rate share comes back once its senders' windows have passed",), [(
  """    def _forget_idle(self, now: float) -> None:
        while self._heap:""",
  """    def _forget_idle(self, now: float) -> None:
        return
        while self._heap:""")]),

 ("R31e the rate window cut into twice as many steps",
  ("a sender speaking in every step of its window is held in exactly 33 buckets",), [(
  """_RATE_BUCKETS = 32""",
  """_RATE_BUCKETS = 64""")]),

 # ---- out-of-scope-refused-and-reportable: the unregistered receiver ----
 ("R34a an unregistered receiver's refusal of an any-registered sender is reportable",
  ("and that refusal is not reportable",
   "refuses, without a reportable verdict"), [(
  """        return (self.authenticated is True and self.outcome in _REPORTABLE
                and self.reason not in _NOT_REPORTABLE)""",
  """        return self.authenticated is True and self.outcome in _REPORTABLE""")]),

 ("R34b 'not registered' and 'not named in the scope' not told apart",
  ("'any registered agent' does not reach an unregistered receiver",
   "registration lookup failing: the recipient counts as unregistered"), [(
  """        if record.scope.allows_recipient(envelope.recipient_id, True):""",
  """        if False:""")]),

 # ---- sanctions-apply-first: what the registrar gives out ----
 ("R33a the public log given out without applying a deadline that passed",
  ("the public log shows a suspension that fell due",), [(
  """            try:
                self._begin()
            except Exception:
                pass
            return copy.deepcopy(self._log.chain)""",
  """            return copy.deepcopy(self._log.chain)""")]),

 ("R33b the signed head given out without applying a deadline that passed",
  ("the signed head covers a suspension that fell due",), [(
  """            now = self._begin()
            chain = self._log.chain""",
  """            now = self._now()
            chain = self._log.chain""")]),

 ("R33c a record given out without applying a deadline that passed",
  ("a record given out after the deadline says SUSPENDED",), [(
  """            now = self._begin()
            return self._sign_record(agent_id, self._entry(agent_id), now)""",
  """            now = self._now()
            return self._sign_record(agent_id, self._entry(agent_id), now)""")]),

 ("R33d a revocation list given out without applying a deadline that passed",
  ("a revocation list given out after the deadline lists the agent",), [(
  """            now = self._begin()
            self._rl_serial += 1""",
  """            now = self._now()
            self._rl_serial += 1""")]),

 ("R33e the public log cannot be read when the clock cannot",
  ("control: with no readable clock the log is still given out",), [(
  """            try:
                self._begin()
            except Exception:
                pass
            return copy.deepcopy(self._log.chain)""",
  """            self._begin()
            return copy.deepcopy(self._log.chain)""")]),

 # ---- attestation-is-read-once ----
 ("R32a a HumanAttestation subclass accepted",
  ("a HumanAttestation subclass, even one carrying a genuine approval",), [(
  """        if type(att) is not HumanAttestation:""",
  """        if not isinstance(att, HumanAttestation):""")]),

 ("R32b an approval's text fields accepted as string subclasses",
  ("the exact class with an action that claims to equal anything",), [(
  """            if type(value) is not str:""",
  """            if not isinstance(value, str):""")]),

 ("R32c an approval's times accepted as number subclasses",
  ("an expired approval whose expiry never compares as past",), [(
  """            if type(value) is not float and type(value) is not int:""",
  """            if not isinstance(value, (int, float)):""")]),

 ("R32d an approval's times need not be finite",
  ("an approval signed with times that are not numbers",), [(
  """            if not math.isfinite(value):
                return None
            values[name] = value""",
  """            values[name] = value""")]),

 ("R32e a fault while copying the approval escapes",
  ("an approval with an oversized time is refused, not a crash",), [(
  """        return HumanAttestation(**values)
    except Exception:
        return None""",
  """        return HumanAttestation(**values)
    except ZeroDivisionError:
        return None""")]),

 ("R32f the v3 check put back (subclasses accepted, the object itself verified and "
  "asked for its principal)",
  ("a subclass that shows the signed action to the signature check and another",
   "an object that fails when inspected is refused, not a crash",
   "the same subclass cannot enrol an agent"), [(
  ATTESTED_PRINCIPAL,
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

 ("R32i COMPOUND: subclasses accepted AND the object itself verified, not its copy",
  ("a subclass that shows the signed action to the signature check and another",), [(
  """        if type(att) is not HumanAttestation:""",
  """        if not isinstance(att, HumanAttestation):"""), (
  ATTESTED_PRINCIPAL,
  ATTESTED_PRINCIPAL.replace("is_human(plain, action=action", "is_human(att, action=action"))]),

 ("R32j COMPOUND: subclasses accepted AND the principal named from the object, not "
  "its copy",
  ("a subclass carrying a non-operator's genuine approval cannot pass as an operator",), [(
  """        if type(att) is not HumanAttestation:""",
  """        if not isinstance(att, HumanAttestation):"""), (
  ATTESTED_PRINCIPAL,
  ATTESTED_PRINCIPAL.replace("return plain.principal if", "return att.principal if"))]),

 ("R32h no plain copy: the object handed in is verified and asked for its principal",
  ("a subclass that shows the signed action to the signature check and another",), [(
  ATTESTED_PRINCIPAL,
  ATTESTED_PRINCIPAL.replace("""    plain = _plain_attestation(att)
    if plain is None:
        return None
""", """    plain = att
"""))]),

 ("R32g COMPOUND: accept whatever the identity layer accepts (no plain copy AND no pin)",
  ("REGISTERED mode: an operator's bare name still cannot reinstate",), [(
  ATTESTED_PRINCIPAL,
  """    plain = att
    try:
        from driftcore.authority.human_identity import is_human
        ok = is_human(plain, action=action, attestation_required=False)
    except Exception:
        return None
    return getattr(plain, "principal", plain) if ok is True else None""")]),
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
