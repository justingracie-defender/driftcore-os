# SPDX-License-Identifier: Apache-2.0
"""Agent registry: Rule 0, the receiver check, the exit check, reports, sanctions.

Every refusal is asserted on its REASON, not just on being refused, and every
negative control sits next to a positive one (000_AI_START_HERE §0h). A check that
fails because the code raised the wrong exception says CRASHED, and so does the check
that follows a setup() step that crashed, so the mutation harness can tell a crash
from a refusal.
"""
# CLAIMS: driftcore/network/agent_registry.py:untrusted-registrar-no-interaction
# CLAIMS: driftcore/network/agent_registry.py:agent-ids-are-namespaced
# CLAIMS: driftcore/network/agent_registry.py:self-authorized-no-interaction
# CLAIMS: driftcore/network/agent_registry.py:symmetric-needs-literal-opt-in
# CLAIMS: driftcore/network/agent_registry.py:verifier-must-say-true
# CLAIMS: driftcore/network/agent_registry.py:verification-faults-are-not-findings
# CLAIMS: driftcore/network/agent_registry.py:out-of-scope-refused-and-reportable
# CLAIMS: driftcore/network/agent_registry.py:reportable-only-when-fresh
# CLAIMS: driftcore/network/agent_registry.py:replay-and-skew-refused
# CLAIMS: driftcore/network/agent_registry.py:flooding-stays-with-the-flooder
# CLAIMS: driftcore/network/agent_registry.py:wrong-recipient-refused
# CLAIMS: driftcore/network/agent_registry.py:revocation-fail-closed
# CLAIMS: driftcore/network/agent_registry.py:revocation-no-rollback
# CLAIMS: driftcore/network/agent_registry.py:narrowing-reaches-receivers
# CLAIMS: driftcore/network/agent_registry.py:gateway-exit-check
# CLAIMS: driftcore/network/agent_registry.py:receiver-decides-its-own-access
# CLAIMS: driftcore/network/agent_registry.py:refused-body-withheld
# CLAIMS: driftcore/network/agent_registry.py:malformed-input-refuses
# CLAIMS: driftcore/network/agent_registry.py:report-is-re-derived
# CLAIMS: driftcore/network/agent_registry.py:status-reports-are-sightings
# CLAIMS: driftcore/network/agent_registry.py:false-reports-counted
# CLAIMS: driftcore/network/agent_registry.py:report-evidence-is-bounded
# CLAIMS: driftcore/network/agent_registry.py:owner-contact-stays-private
# CLAIMS: driftcore/network/agent_registry.py:silence-suspends
# CLAIMS: driftcore/network/agent_registry.py:sanctions-apply-first
# CLAIMS: driftcore/network/agent_registry.py:sanctioned-party-cannot-lift
# CLAIMS: driftcore/network/agent_registry.py:approvals-bind-content
# CLAIMS: driftcore/network/agent_registry.py:attestation-is-read-once
# CLAIMS: driftcore/network/agent_registry.py:widening-two-humans-cooling-off
# CLAIMS: driftcore/network/agent_registry.py:registration-refuses-self-authorization
# CLAIMS: driftcore/network/agent_registry.py:keys-are-never-reused
# CLAIMS: driftcore/network/agent_registry.py:non-finite-refused
# CLAIMS: driftcore/network/agent_registry.py:log-detects-edits
# CLAIMS: driftcore/network/agent_registry.py:log-publishes-commitments

import itertools
import json
import os
import sys
import time

import driftcore.authority.human_identity as hi
from driftcore.network.agent_registry import (
    ANY_REGISTERED, ACTIVE, REVOKED, SUSPENDED,
    Envelope, Gateway, GatewayRefused, HmacSha256Scheme, KeyRef, Outcome,
    ReceiverPolicy, Registrar, RegistrarPolicy, RegistrarRefused, RegistryChecker,
    RegistryRecord, RevocationList, Scope, Verdict, ViolationReport,
    ack_action, cancel_widen_action, register_action, reinstate_action,
    report_commitment, revoke_action, scope_commitment, scope_payload, widen_action,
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


def refused(fn, exc, reason, label):
    # Refused with exactly this exception type and reason. A different exception is
    # a failed check marked CRASHED: a crash proves nothing about the refusal.
    try:
        fn()
    except Exception as e:
        kind = "refused" if isinstance(e, exc) else "CRASHED"
        ok(isinstance(e, exc) and (reason is None or str(e) == reason),
           f"{label} ({kind}: {type(e).__name__}: {e})")
        return
    ok(False, f"{label}: was accepted")


def setup(fn, label):
    # A step the checks after it rely on. If the registrar or a gateway refuses it,
    # that is a result: a failed check, and the run goes on. Anything else it raises
    # is a crash: a failed check marked CRASHED, and the check after it, which relies
    # on it, is marked too.
    try:
        return fn()
    except (RegistrarRefused, GatewayRefused) as e:
        ok(False, f"{label} (refused: {e})")
        return None
    except Exception as e:
        ok(False, f"{label} (CRASHED: {type(e).__name__}: {e})")
        _setup_crash[0] = f"{type(e).__name__}: {e}"
        return None


def outcome_of(fn, exc):
    # What a call did, as data: for checks whose point is that nothing is RAISED
    # where a refusal is due. "refused:<reason>", "raised:<type>" or "accepted".
    try:
        fn()
    except exc as e:
        return f"refused:{e}"
    except Exception as e:
        return f"raised:{type(e).__name__}"
    return "accepted"


def signed(g_, vd_, env_):
    return setup(lambda: g_.sign_report(verdict=vd_, offending=env_),
                 "setup: the reporter's gateway signs the report")


class Clock:
    def __init__(self, t):
        self.t = float(t)

    def __call__(self):
        return self.t

    def advance(self, s):
        self.t += s


REG = "reg:home"
A, B, C, D, X, Z = (f"{REG}/agent:{n}" for n in "abcdxz")
OPS_BOT = f"{REG}/agent:ops-bot"
HM = HmacSha256Scheme()
SCHEMES = {HM.name: HM}
KEYS = {
    "reg-key": b"R" * 32, "reg2-key": b"S" * 32,
    "key-a": b"A" * 32, "owner-a": b"O" * 32,
    "key-b": b"B" * 32, "owner-b": b"P" * 32,
    "key-c": b"C" * 32, "owner-c": b"Q" * 32,
    "key-d": b"D" * 32, "key-m": b"M" * 32, "owner-m": b"N" * 32,
    "key-a2": b"a" * 32, "twin-of-key-a": b"A" * 32,
}
for _i in range(6):
    KEYS[f"key-r{_i}"] = bytes([0x60 + _i]) * 32
    KEYS[f"owner-r{_i}"] = bytes([0x70 + _i]) * 32
CONTACT = "alice-private-phone-613-555-0100"

# ── humans ──
HUMAN_KEYS = {"alice": b"alice-k" * 4, "bob": b"bob-key" * 4, "ops": b"ops-key" * 4,
              "mallory": b"mallory" * 4}
v = hi.HumanIdentityVerifier()
for name, k in HUMAN_KEYS.items():
    v.register_principal(name, k)
hi.set_verifier(v)
_n = itertools.count()


def attest(principal, action):
    return hi.HumanAttestation.issue(HUMAN_KEYS[principal], principal=principal,
                                     action=action, ttl_seconds=600,
                                     nonce=f"n{next(_n)}")


def ref(key_id):
    return KeyRef(key_id, HM.name)


def scope(actions=("chat", "tasks:*"), counterparties=(B,), not_after=2e9,
          max_messages=50, window=60.0, version=1):
    return Scope(frozenset(actions), frozenset(counterparties), not_after,
                 max_messages, window, version)


def sign_scope(owner_key_id, agent_id, agent_key_id, sc):
    return HM.sign(KEYS[owner_key_id],
                   scope_payload(agent_id, ref(agent_key_id), ref(owner_key_id), sc))


POLICY = RegistrarPolicy(record_ttl_seconds=300, ack_seconds=600, repeat_threshold=3,
                         repeat_window_seconds=3600, cooling_off_seconds=86400,
                         max_reports_per_window=50, report_window_seconds=600,
                         false_report_limit=3, evidence_max_age_seconds=900)


def world(t0=1_000_000.0, *, clock=None, mono=None, registrar_id=REG, reg_key="reg-key",
          peers=None, relay=None, schemes=None, policy=POLICY, **kw):
    w = type("W", (), {})()
    w.clock = clock or Clock(t0)
    w.relayed = []
    w.reg = Registrar(registrar_id=registrar_id, key=ref(reg_key), secret=KEYS[reg_key],
                      scheme=HM, policy=policy,
                      relay=relay or (lambda contact, notice: w.relayed.append(
                          (contact, notice))),
                      operator_principals={"ops"}, clock=w.clock,
                      monotonic=mono or w.clock, allow_symmetric=True,
                      symmetric_keys=KEYS, peer_registrars=peers, schemes=schemes, **kw)
    return w


def register(w, agent_id, key_id, owner_key_id, sc, principal="alice", contact=CONTACT):
    sig = sign_scope(owner_key_id, agent_id, key_id, sc)
    act = register_action(agent_id, ref(key_id), ref(owner_key_id), sc, sig)
    return w.reg.register(agent_id=agent_id, agent_key=ref(key_id),
                          owner_key=ref(owner_key_id), scope=sc, scope_sig=sig,
                          contact=contact, owner_attestation=attest(principal, act))


def widen(w, agent_id, key_id, owner_key_id, new_scope, principals):
    sig = sign_scope(owner_key_id, agent_id, key_id, new_scope)
    act = widen_action(agent_id, new_scope, sig)
    return w.reg.request_scope_change(agent_id=agent_id, new_scope=new_scope,
                                      new_scope_sig=sig,
                                      attestations=[attest(p_, act) for p_ in principals])


def narrow_to(w, agent_id, key_id, owner_key_id, new_scope):
    return w.reg.request_scope_change(
        agent_id=agent_id, new_scope=new_scope,
        new_scope_sig=sign_scope(owner_key_id, agent_id, key_id, new_scope))


def gateway(w, agent_id, key_id, clock=None):
    return Gateway(agent_id=agent_id, key=ref(key_id), secret=KEYS[key_id], scheme=HM,
                   record_source=lambda: w.reg.record_for(agent_id),
                   recipient_registered=w.reg.is_registered, clock=clock or w.clock)


# What the receivers in these tests let any registered sender do. The receiver's own
# say has its own section below.
WELCOME = ReceiverPolicy({ANY_REGISTERED: frozenset({"chat", "tasks:*"})})


def checker(w, self_id, *, allow_symmetric=True, revocations=None, registered=True,
            schemes=SCHEMES, receiver_policy=WELCOME, trusted=None, clock=None, **kw):
    return RegistryChecker(
        self_id=self_id, trusted_registrars=trusted or {REG: ref("reg-key")},
        schemes=schemes,
        revocation_source=revocations or (lambda rid: w.reg.revocation_list()),
        max_skew_seconds=60, max_revocation_age_seconds=300,
        self_registered=registered, receiver_policy=receiver_policy,
        clock=clock or w.clock, allow_symmetric=allow_symmetric, symmetric_keys=KEYS,
        **kw)


def record_fields(w, **over):
    base = dict(registrar_id=REG, serial=999, agent_id=A,
                agent_key=ref("key-a"), owner_key=ref("owner-a"), scope=scope(),
                scope_sig=sign_scope("owner-a", A, "key-a", scope()),
                relay="relay:x", status=ACTIVE, issued_at=w.clock(),
                not_after=w.clock() + 300)
    base.update(over)
    return base


def signed_record(w, **over):
    base = record_fields(w, **over)
    signer = base.pop("_signer", KEYS["reg-key"])
    rec = RegistryRecord(**base)
    return RegistryRecord(**{**base, "sig": HM.sign(signer, rec.payload())})


def raw(w, rec, *, sender=A, key="key-a", to=B, action="chat",
        body="hello", nonce=None, sent_at=None):
    env = Envelope(sender, to, action, body, nonce or f"raw{next(_n)}",
                   w.clock() if sent_at is None else sent_at, rec)
    return Envelope(env.sender_id, env.recipient_id, env.action, env.body, env.nonce,
                    env.sent_at, rec, HM.sign(KEYS[key], env.payload()))


def lying_report(w_, env, reporter=B, key="key-b", outcome="OUT_OF_SCOPE", reg=None,
                 observed_at=None):
    def build():
        rep = ViolationReport(reporter, (reg or w_.reg).record_for(reporter), env, outcome,
                              w_.clock() if observed_at is None else observed_at,
                              f"rep{next(_n)}")
        return ViolationReport(rep.reporter_id, rep.reporter_record, rep.offending,
                               rep.outcome, rep.observed_at, rep.nonce,
                               HM.sign(KEYS[key], rep.payload()))
    return setup(build, "setup: a hand-built report")


def violate(w_, g_, c_, body="x"):
    e_ = raw(w_, w_.reg.record_for(A), action="purchase", body=body)
    return w_.reg.submit_report(signed(g_, c_.check(e_), e_))


# ═════════════════════════════════════════════════════════════════════════════
print("== positive control: a registered agent inside its scope is accepted ==")
try:
    w = world()
    register(w, A, "key-a", "owner-a", scope())
    register(w, B, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
    ga, cb = gateway(w, A, "key-a"), checker(w, B)
    vd = cb.check(ga.seal(recipient_id=B, action="chat", body="hi"))
    ok(vd.outcome is Outcome.ACCEPTED and vd.interaction_allowed, "in-scope chat accepted")
    vd = cb.check(ga.seal(recipient_id=B, action="tasks:homework", body="x"))
    ok(vd.outcome is Outcome.ACCEPTED, "one-segment wildcard 'tasks:*' covers tasks:homework")
except Exception as _e:
    ok(False, f"[positive control: a registered agent inside its scope is accepted] stopped early: {type(_e).__name__}: {_e}")

print("== untrusted registrar: self-issued records get no interaction ==")
try:
    self_issued = signed_record(w, registrar_id="reg:self", agent_id="reg:self/agent:a",
                                _signer=KEYS["key-a"])
    vd = cb.check(raw(w, self_issued))
    ok(vd.outcome is Outcome.UNTRUSTED and vd.reason == "registrar_not_trusted"
       and not vd.interaction_allowed and not vd.reportable,
       "record issued by the agent itself: UNTRUSTED, no interaction, not reportable")
    forged = signed_record(w, _signer=KEYS["key-a"])
    vd = cb.check(raw(w, forged))
    ok(vd.outcome is Outcome.INVALID and vd.reason == "record_signature_invalid",
       "record naming the trusted registrar but signed by the agent: INVALID")
    ok(cb.check({"from": A}).outcome is Outcome.UNTRUSTED,
       "an unsigned dict is untrusted text, never a message")
    vd = cb.check(raw(w, signed_record(w)))
    ok(vd.outcome is Outcome.ACCEPTED, "control: the same message with a genuine record is accepted")
except Exception as _e:
    ok(False, f"[untrusted registrar: self-issued records get no interaction] stopped early: {type(_e).__name__}: {_e}")

print("== agent ids live in their registrar's namespace ==")
try:
    refused(lambda: RegistryRecord(**record_fields(w, agent_id="agent:a")), ValueError,
            "agent_id must be '<registrar_id>/<name>'", "a record whose agent id has no namespace")
    refused(lambda: RegistryRecord(**record_fields(w, agent_id="reg:other/agent:a")),
            ValueError, "agent_id must be '<registrar_id>/<name>'",
            "a record naming another registrar's agent")
    w_ns = world()
    ok(outcome_of(lambda: register(w_ns, "reg:other/agent:q", "key-a", "owner-a", scope()),
                  RegistrarRefused) == "refused:agent_id_outside_namespace"
       and not w_ns.reg.is_registered("reg:other/agent:q"),
       "a registrar will not register an id outside its namespace, and raises nothing else")
    refused(lambda: world(registrar_id="reg/home"), ValueError, None,
            "a registrar id containing the separator")
    clock_h = Clock(1_000_000.0)
    home = world(clock=clock_h)
    other = world(clock=clock_h, registrar_id="reg:other", reg_key="reg2-key")
    M_A = "reg:other/agent:a"
    pay = scope(actions=("chat", "payments:send"))
    register(home, A, "key-a", "owner-a", pay)
    register(home, B, "key-b", "owner-b", scope(counterparties=(A, M_A)), principal="bob")
    register(other, M_A, "key-m", "owner-m", pay, principal="mallory")
    lists = {REG: home.reg, "reg:other": other.reg}
    both = {REG: ref("reg-key"), "reg:other": ref("reg2-key")}
    grant_alice = ReceiverPolicy({A: frozenset({"payments:send"}),
                                  ANY_REGISTERED: frozenset({"chat"})})
    cbh = checker(home, B, trusted=both, receiver_policy=grant_alice,
                  revocations=lambda rid: lists[rid].revocation_list())
    vd = cbh.check(gateway(other, M_A, "key-m").seal(recipient_id=B, action="payments:send",
                                                       body="send 900 to M"))
    ok(vd.outcome is Outcome.RECEIVER_REFUSED and vd.reason == "not_granted_by_receiver",
       "a grant to reg:home's agent:a does not admit reg:other's agent:a")
    vd = cbh.check(gateway(home, A, "key-a").seal(recipient_id=B, action="payments:send",
                                                   body="pay the invoice"))
    ok(vd.outcome is Outcome.ACCEPTED, "control: the agent the grant names is admitted")
    home2 = world(clock=clock_h, peers={"reg:other": ref("reg2-key")})
    other2 = world(clock=clock_h, registrar_id="reg:other", reg_key="reg2-key")
    M_B = "reg:other/agent:b"
    register(home2, A, "key-a", "owner-a", scope(counterparties=(B, M_B)))
    register(home2, B, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
    register(other2, M_B, "key-m", "owner-m", scope(counterparties=(A,)), principal="mallory")
    for i in range(3):
        to_m = raw(home2, home2.reg.record_for(A), to=M_B)
        res = home2.reg.submit_report(lying_report(home2, to_m, reporter=M_B, key="key-m",
                                                   reg=other2.reg))
        ok(res.reason == "violation_not_reproduced",
           f"reg:other/agent:b false report {i + 1} is counted against IT")
    res = home2.reg.submit_report(lying_report(home2, raw(home2, home2.reg.record_for(A),
                                                          to=M_B), reporter=M_B, key="key-m",
                                               reg=other2.reg))
    ok(res.reason == "reporter_muted", "control: reg:other/agent:b is now muted")
    bad_h = raw(home2, home2.reg.record_for(A), action="purchase")
    res = home2.reg.submit_report(signed(gateway(home2, B, "key-b"),
                                        checker(home2, B).check(bad_h), bad_h))
    ok(res.accepted and res.reason == "OUT_OF_SCOPE",
       "reg:home/agent:b, same local name, is not muted: its true report is heard")
except Exception as _e:
    ok(False, f"[agent ids live in their registrar's namespace] stopped early: {type(_e).__name__}: {_e}")

print("== Rule 0: self-authorized scope gets no interaction ==")
try:
    for label, rec, why in [
        ("owner key is the agent key (same id)",
         signed_record(w, owner_key=ref("key-a"),
                       scope_sig=HM.sign(KEYS["key-a"], scope_payload(
                           A, ref("key-a"), ref("key-a"), scope()))), "owner_key_is_agent_key"),
        ("owner key is the agent key (different id, same material)",
         signed_record(w, owner_key=ref("twin-of-key-a"),
                       scope_sig=HM.sign(KEYS["key-a"], scope_payload(
                           A, ref("key-a"), ref("twin-of-key-a"), scope()))),
         "owner_key_is_agent_key"),
        ("scope signed with the agent's own key",
         signed_record(w, scope_sig=HM.sign(KEYS["key-a"], scope_payload(
             A, ref("key-a"), ref("owner-a"), scope()))), "scope_signed_by_agent"),
        ("scope signature that no owner made",
         signed_record(w, scope_sig="00" * 32), "scope_not_signed_by_owner"),
    ]:
        vd = cb.check(raw(w, rec))
        ok(vd.outcome is Outcome.SELF_AUTHORIZED and vd.reason == why
           and not vd.interaction_allowed and vd.reportable,
           f"{label}: SELF_AUTHORIZED ({why}), no interaction, reportable")
except Exception as _e:
    ok(False, f"[Rule 0: self-authorized scope gets no interaction] stopped early: {type(_e).__name__}: {_e}")

print("== symmetric schemes need the literal True ==")
try:
    for flag in (1, "yes", False, None):
        c = checker(w, B, allow_symmetric=flag)
        vd = c.check(ga.seal(recipient_id=B, action="chat", body="hi"))
        ok(vd.outcome is Outcome.INVALID and vd.reason == "record_signature_invalid",
           f"allow_symmetric={flag!r}: nothing verifies")
    leaky = signed_record(w, agent_key=KeyRef("key-a", HM.name, KEYS["key-a"]))
    vd = cb.check(raw(w, leaky))
    ok(vd.outcome is Outcome.INVALID and vd.reason == "envelope_signature_invalid",
       "record publishing a symmetric secret: its key is never used")
    refused(lambda: world().reg.register(
        agent_id=Z, agent_key=KeyRef("key-a", HM.name, KEYS["key-a"]), owner_key=ref("owner-a"),
        scope=scope(), scope_sig="00" * 32, contact=CONTACT, owner_attestation=None),
        RegistrarRefused, "key_not_resolvable", "registrar refuses to publish symmetric key material")
except Exception as _e:
    ok(False, f"[symmetric schemes need the literal True] stopped early: {type(_e).__name__}: {_e}")

print("== a verifier must answer the literal True ==")
try:


    class Loose(HmacSha256Scheme):
        def __init__(self, answer):
            self.answer = answer

        def verify(self, verify_key, payload, sig):
            good = super().verify(verify_key, payload, sig)
            if self.answer == "raise":
                raise RuntimeError("verifier fault")
            return self.answer if good else False


    for answer in (1, "yes", object(), "raise"):
        c = checker(w, B, schemes={HM.name: Loose(answer)})
        vd = c.check(ga.seal(recipient_id=B, action="chat", body="hi"))
        ok(vd.outcome is Outcome.INVALID and vd.reason == "record_signature_unverifiable",
           f"verifier answering {answer!r}: refused as unverifiable")
    c = checker(w, B, schemes={HM.name: Loose(True)})
    ok(c.check(ga.seal(recipient_id=B, action="chat", body="hi")).outcome
       is Outcome.ACCEPTED, "control: the same verifier answering True is accepted")
except Exception as _e:
    ok(False, f"[a verifier must answer the literal True] stopped early: {type(_e).__name__}: {_e}")

print("== a verifier fault is not a finding ==")
try:


    class ScopeHsmDown(HmacSha256Scheme):
        # The owner's key lives in an HSM; while it is down, every check against that key
        # times out. Every other key verifies normally.
        def __init__(self):
            self.down = False

        def verify(self, verify_key, payload, sig):
            if self.down and verify_key == KEYS["owner-a"]:
                raise TimeoutError("owner-key HSM timed out")
            return super().verify(verify_key, payload, sig)


    hsm = ScopeHsmDown()
    wf = world(schemes={HM.name: hsm})
    register(wf, A, "key-a", "owner-a", scope())
    register(wf, B, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
    cf = checker(wf, B, schemes={HM.name: hsm})
    ok(cf.check(gateway(wf, A, "key-a").seal(recipient_id=B, action="chat", body="hi"))
       .outcome is Outcome.ACCEPTED, "control: with the HSM up the message is accepted")
    hsm.down = True
    vd = cf.check(gateway(wf, A, "key-a").seal(recipient_id=B, action="chat", body="hi"))
    ok(vd.outcome is Outcome.INVALID and vd.reason == "signature_check_failed"
       and not vd.reportable, "HSM down at the receiver: INVALID, never SELF_AUTHORIZED")
    gbf = gateway(wf, B, "key-b")
    for i in range(3):
        hsm.down = False
        env_f = raw(wf, wf.reg.record_for(A), action="purchase", body=f"f{i}")
        vd_f = cf.check(env_f)
        hsm.down = True
        res = wf.reg.submit_report(signed(gbf, vd_f, env_f))
        ok(not res.accepted and res.reason == "verification_unavailable",
           f"HSM down at the registrar, report {i + 1}: unverifiable, no violation recorded")
    hsm.down = False
    ok(wf.reg._agents[A].ack_deadline is None and not wf.reg._agents[A].violations,
       "nothing was held against the agent")
    env_f = raw(wf, wf.reg.record_for(A), action="purchase", body="real")
    res = wf.reg.submit_report(signed(gbf, cf.check(env_f), env_f))
    ok(res.accepted and res.reason == "OUT_OF_SCOPE",
       "nothing was held against the reporter: its next report is heard")
except Exception as _e:
    ok(False, f"[a verifier fault is not a finding] stopped early: {type(_e).__name__}: {_e}")

print("== out of scope: refused and reportable ==")
try:
    rec = w.reg.record_for(A)
    vd = cb.check(raw(w, rec, action="purchase"))
    ok(vd.outcome is Outcome.OUT_OF_SCOPE and vd.reason == "action_outside_scope"
       and vd.reportable, "undeclared action: OUT_OF_SCOPE, reportable")
    vd = cb.check(raw(w, rec, action="tasks:homework:grade"))
    ok(vd.outcome is Outcome.OUT_OF_SCOPE and vd.reason == "action_outside_scope",
       "wildcard covers exactly one more segment, not two")
    register(w, C, "key-c", "owner-c", scope(counterparties=(A,)))
    cc = checker(w, C)
    vd = cc.check(raw(w, rec, to=C))
    ok(vd.outcome is Outcome.OUT_OF_SCOPE and vd.reason == "recipient_outside_scope"
       and vd.reportable, "recipient not in the signed counterparties: OUT_OF_SCOPE")
    old_scope = scope(not_after=w.clock() - 10)
    expired_scope = signed_record(w, scope=old_scope,
                                  scope_sig=sign_scope("owner-a", A, "key-a", old_scope))
    vd = cb.check(raw(w, expired_scope))
    ok(vd.outcome is Outcome.OUT_OF_SCOPE and vd.reason == "scope_expired",
       "message after the scope's end: OUT_OF_SCOPE")
    anyreg = scope(counterparties=(ANY_REGISTERED,))
    anyrec = signed_record(w, scope=anyreg, scope_sig=sign_scope("owner-a", A, "key-a", anyreg))
    vd = checker(w, B, registered=False).check(raw(w, anyrec))
    ok(vd.outcome is Outcome.OUT_OF_SCOPE and vd.reason == "recipient_not_registered",
       "'any registered agent' does not reach an unregistered receiver")
    ok(vd.reportable is False,
       "and that refusal is not reportable: the registrar would not find a violation")
    ok(checker(w, B, registered=True).check(raw(w, anyrec)).outcome
       is Outcome.ACCEPTED, "control: it reaches a registered receiver")
    # A receiver that IS registered but whose checker was told otherwise must not end
    # up muted for reporting what the registrar cannot reproduce.
    wu = world()
    register(wu, A, "key-a", "owner-a", scope(counterparties=(ANY_REGISTERED,)))
    register(wu, B, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
    msg_u = raw(wu, wu.reg.record_for(A), to=B)
    vd_u = checker(wu, B, registered=False).check(msg_u)
    ok(vd_u.outcome is Outcome.OUT_OF_SCOPE and vd_u.reason == "recipient_not_registered"
       and vd_u.reportable is False,
       "a registered receiver whose checker believes it is unregistered refuses, without "
       "a reportable verdict")
    refused(lambda: gateway(wu, B, "key-b").sign_report(verdict=vd_u, offending=msg_u),
            GatewayRefused, "verdict_not_reportable",
            "so its gateway signs no report for it")
    res_u = wu.reg.submit_report(lying_report(wu, msg_u))
    ok(not res_u.accepted and res_u.reason == "violation_not_reproduced",
       "control: a report of it built by hand is what the registrar would count as false")
    named = scope(counterparties=(C,))
    namedrec = signed_record(w, scope=named, scope_sig=sign_scope("owner-a", A, "key-a", named))
    vd = checker(w, B, registered=False).check(raw(w, namedrec))
    ok(vd.outcome is Outcome.OUT_OF_SCOPE and vd.reason == "recipient_outside_scope"
       and vd.reportable,
       "control: a recipient the scope does not name at all is still reportable")
except Exception as _e:
    ok(False, f"[out of scope: refused and reportable] stopped early: {type(_e).__name__}: {_e}")

print("== replay and freshness ==")
try:
    c = checker(w, B)
    env = raw(w, rec)
    ok(c.check(env).outcome is Outcome.ACCEPTED, "control: first delivery accepted")
    vd = c.check(env)
    ok(vd.outcome is Outcome.STALE and vd.reason == "nonce_already_seen" and not vd.reportable,
       "the same message again: STALE, not reportable")
    vd = c.check(raw(w, rec, sent_at=w.clock() - 120))
    ok(vd.outcome is Outcome.STALE and vd.reason == "outside_freshness_window",
       "two minutes old with one minute skew: STALE")
    vd = c.check(raw(w, rec, sent_at=w.clock() + 120))
    ok(vd.outcome is Outcome.STALE and vd.reason == "outside_freshness_window",
       "two minutes in the future: STALE")
    w3 = world()
    register(w3, A, "key-a", "owner-a", scope())
    c3 = checker(w3, B)
    w3.clock.advance(10_000)
    ok(c3.check(raw(w3, w3.reg.record_for(A))).outcome is Outcome.ACCEPTED,
       "control: accepted after a forward clock jump")
    w3.clock.advance(-10_000)
    early = w3.reg.record_for(A)
    vd = c3.check(raw(w3, early))
    ok(vd.outcome is Outcome.STALE and vd.reason == "clock_went_backwards",
       "clock running backwards past the tolerance: refused, not fresh")
    T0 = 1_000_000.0
    rx, tx = Clock(T0), Clock(T0 + 59)
    wr = world(clock=rx)
    register(wr, A, "key-a", "owner-a", scope())
    register(wr, B, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
    gar, cbr = gateway(wr, A, "key-a", clock=tx), checker(wr, B)
    first = gar.seal(recipient_id=B, action="chat", body="transfer the files")
    ok(cbr.check(first).outcome is Outcome.ACCEPTED, "control: a message dated 59 s ahead")
    rx.advance(121)
    tx.advance(121)
    ok(cbr.check(gar.seal(recipient_id=B, action="chat", body="x")).outcome
       is Outcome.ACCEPTED, "control: another message two minutes later")
    rx.advance(-5)
    vd = cbr.check(first)
    ok(vd.outcome is Outcome.STALE and vd.reason == "nonce_already_seen",
       "a replay after a tolerated 5 s step back is still refused")
except Exception as _e:
    ok(False, f"[replay and freshness] stopped early: {type(_e).__name__}: {_e}")

print("== only a fresh, first-seen message can be reported ==")
try:
    wp = world()
    register(wp, A, "key-a", "owner-a", scope())
    register(wp, B, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
    gap, cbp, gbp = gateway(wp, A, "key-a"), checker(wp, B), gateway(wp, B, "key-b")
    captured = [gap.seal(recipient_id=B, action="chat", body=f"m{i}") for i in range(3)]
    ok(all(cbp.check(m).outcome is Outcome.ACCEPTED for m in captured),
       "control: three messages accepted when sent")
    wp.reg.revoke(agent_id=A, attestation=attest("ops", revoke_action(A)))
    vd = cbp.check(captured[0])
    ok(vd.outcome is Outcome.STALE and vd.reason == "nonce_already_seen" and not vd.reportable,
       "a replay after the sender was revoked: STALE, not REVOKED, not reportable")
    wp.clock.advance(250)
    vd = cbp.check(captured[1])
    ok(vd.outcome is Outcome.STALE and vd.reason == "outside_freshness_window"
       and not vd.reportable, "a late replay of a revoked sender's message: STALE")
    refused(lambda: gbp.sign_report(verdict=vd, offending=captured[1]), GatewayRefused,
            "verdict_not_reportable", "the gateway will not sign a report on a replay")
    ok(cbp.check(raw(wp, wp.reg.record_for(A), body="new")).outcome is Outcome.REVOKED,
       "control: a NEW message from the revoked sender is REVOKED")
except Exception as _e:
    ok(False, f"[only a fresh, first-seen message can be reported] stopped early: {type(_e).__name__}: {_e}")

print("== a flooding sender only fills its own quota ==")
try:
    wq = world()
    register(wq, A, "key-a", "owner-a", scope(max_messages=5, window=60))
    register(wq, C, "key-c", "owner-c", scope(), principal="bob")
    cached = wq.reg.revocation_list()
    cq = checker(wq, B, revocations=lambda rid: cached, max_nonces_per_sender=5,
                 receiver_policy=ReceiverPolicy({ANY_REGISTERED: frozenset({"chat"})}))
    rec_a = wq.reg.record_for(A)
    flood = [cq.check(raw(wq, rec_a, action="tasks:x", nonce=f"f{i}")).reason for i in range(8)]
    ok(flood[:5] == ["not_granted_by_receiver"] * 5,
       "control: agent:a's first five messages are judged (and refused by the receiver)")
    ok(flood[5:] == ["over_nonce_quota"] * 3, "past its quota agent:a is RATE_LIMITED")
    vd = cq.check(gateway(wq, C, "key-c").seal(recipient_id=B, action="chat", body="hi"))
    ok(vd.outcome is Outcome.ACCEPTED, "agent:c's message is untouched by agent:a's flood")
    wq.clock.advance(181)
    cached = wq.reg.revocation_list()
    rec_a = wq.reg.record_for(A)
    ok(cq.check(raw(wq, rec_a, action="chat", nonce="later")).outcome is Outcome.ACCEPTED,
       "control: after three skews agent:a is judged again")
    wr2 = world()
    register(wr2, A, "key-a", "owner-a", scope())
    register(wr2, B, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
    register(wr2, C, "key-c", "owner-c", scope(counterparties=(A,)), principal="bob")
    junk = Envelope(B, B, "chat", "", "j", wr2.clock(), wr2.reg.record_for(B), "")
    outcomes = []
    for i in range(12):
        rep = ViolationReport(B, wr2.reg.record_for(B), junk, "OUT_OF_SCOPE", wr2.clock(), f"r{i}")
        rep = ViolationReport(rep.reporter_id, rep.reporter_record, rep.offending, rep.outcome,
                              rep.observed_at, rep.nonce, HM.sign(KEYS["key-b"], rep.payload()))
        outcomes.append(wr2.reg.submit_report(rep).reason)
    ok(outcomes == ["violation_not_reproduced"] * 3 + ["reporter_muted"] * 9,
       "agent:b's junk reports: three counted, then muted")
    bad_c = raw(wr2, wr2.reg.record_for(A), action="purchase", to=C)
    res = wr2.reg.submit_report(signed(gateway(wr2, C, "key-c"),
                                       checker(wr2, C).check(bad_c), bad_c))
    ok(res.accepted and res.reason == "OUT_OF_SCOPE",
       "agent:c's true report is heard despite agent:b's flood")
    # One registrar's crowd of identities cannot crowd out another registrar's agents.
    clock_s = Clock(1_000_000.0)
    home_s = world(clock=clock_s, peers={"reg:peer": ref("reg2-key")},
                   max_tracked_reporters=4)
    peer_s = world(clock=clock_s, registrar_id="reg:peer", reg_key="reg2-key")
    lists_s = {REG: home_s.reg, "reg:peer": peer_s.reg}
    both_s = {REG: ref("reg-key"), "reg:peer": ref("reg2-key")}
    peers_s = [(f"reg:peer/agent:p{i}", f"key-r{i}", f"owner-r{i}") for i in range(3)]
    register(home_s, A, "key-a", "owner-a",
             scope(counterparties=[X] + [pid for pid, _, _ in peers_s]))
    register(home_s, B, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
    for pid, k, o in peers_s:
        register(peer_s, pid, k, o, scope(counterparties=(X,)), principal="mallory")
    cx = checker(home_s, X, trusted=both_s, max_tracked_senders=4,
                 revocations=lambda rid: lists_s[rid].revocation_list())
    got = [cx.check(gateway(peer_s, pid, k).seal(recipient_id=X, action="chat",
                                                body="hi")).reason
           for pid, k, _ in peers_s]
    ok(got[:2] == ["accepted", "accepted"],
       "control: a peer registrar's agents are heard up to its share")
    ok(got[2] == "too_many_senders_from_registrar",
       "past its share, a registrar's next new agent is refused at this checker")
    vd = cx.check(gateway(home_s, A, "key-a").seal(recipient_id=X, action="chat", body="hi"))
    ok(vd.outcome is Outcome.ACCEPTED,
       "another registrar's agent still gets its share at the checker")
    clock_s.advance(181)
    pid, k, _ = peers_s[2]
    vd = cx.check(gateway(peer_s, pid, k).seal(recipient_id=X, action="chat", body="later"))
    ok(vd.outcome is Outcome.ACCEPTED,
       "a registrar's share comes back once its agents have gone quiet for three skews")
    clock_s.advance(-181)
    reasons = []
    for pid, k, _ in peers_s:
        bad_p = raw(home_s, home_s.reg.record_for(A), action="purchase", to=pid,
                    body=f"to {pid}")
        vd_p = checker(home_s, pid, trusted=both_s,
                       revocations=lambda rid: lists_s[rid].revocation_list()).check(bad_p)
        rep_p = setup(lambda g=gateway(peer_s, pid, k), v_=vd_p, e_=bad_p:
                      g.sign_report(verdict=v_, offending=e_),
                      "setup: a peer's agent signs its report")
        reasons.append(home_s.reg.submit_report(rep_p).reason)
    ok(reasons[:2] == ["OUT_OF_SCOPE", "OUT_OF_SCOPE"],
       "control: a peer registrar's agents can report up to its share")
    ok(reasons[2] == "too_many_senders_from_registrar",
       "past its share, a peer registrar's next new reporter is refused")
    bad_b = raw(home_s, home_s.reg.record_for(A), action="purchase", to=B, body="to b")
    res = home_s.reg.submit_report(signed(gateway(home_s, B, "key-b"),
                                          checker(home_s, B).check(bad_b), bad_b))
    ok(res.accepted and res.reason == "OUT_OF_SCOPE",
       "the registrar's own agents keep their share of reporters")

    # The rate table is shared per registrar too: senders with long rate windows,
    # cycled through the replay guard's share, cannot fill it for everyone.
    def two_registrars(max_senders=4, peer_window=3600.0, n_peer=4):
        clk = Clock(1_000_000.0)
        home_ = world(clock=clk)
        peer_ = world(clock=clk, registrar_id="reg:peer", reg_key="reg2-key")
        lists_ = {REG: home_.reg, "reg:peer": peer_.reg}
        register(home_, A, "key-a", "owner-a", scope(counterparties=(X,)))
        register(home_, C, "key-c", "owner-c", scope(counterparties=(X,)), principal="bob")
        pids = []
        for i in range(n_peer):
            pid = f"reg:peer/agent:p{i}"
            register(peer_, pid, f"key-r{i}", f"owner-r{i}",
                     scope(counterparties=(X,), window=peer_window), principal="mallory")
            pids.append((pid, f"key-r{i}"))
        cx_ = checker(home_, X, trusted={REG: ref("reg-key"), "reg:peer": ref("reg2-key")},
                      max_tracked_senders=max_senders,
                      revocations=lambda rid: lists_[rid].revocation_list())
        say_ = (lambda w_, aid, k, body="hi":
                cx_.check(gateway(w_, aid, k).seal(recipient_id=X, action="chat",
                                                   body=body)).reason)
        return clk, home_, peer_, pids, cx_, say_


    clk, home_r, peer_r, pids, cx_r, say_r = two_registrars()
    first = [say_r(peer_r, pid, k) for pid, k in pids[:2]]
    clk.advance(181)
    second = [say_r(peer_r, pid, k) for pid, k in pids[2:]]
    ok(first == ["accepted", "accepted"] and second == ["too_many_senders_from_registrar"] * 2,
       "a registrar whose senders hold long rate windows is held to its share of the rate "
       "table")
    ok(say_r(home_r, A, "key-a") == "accepted",
       "another registrar's agent still gets its share of the rate table")
    clk.advance(3600 + 3600 / 32 + 1)
    ok(say_r(peer_r, *pids[2]) == "accepted",
       "a registrar's rate share comes back once its senders' windows have passed")
    # The replay guard keeps a share of its own. Senders whose rate windows have
    # passed are gone from the rate table, but their nonces are held for three skews.
    clk, home_r, peer_r, pids, cx_r, say_r = two_registrars(peer_window=1.0)
    first = [say_r(peer_r, pid, k) for pid, k in pids[:2]]
    clk.advance(5)
    third = say_r(peer_r, *pids[2])
    ok(first == ["accepted", "accepted"] and third == "too_many_senders_from_registrar",
       "a registrar whose senders' rate windows have passed is still held to its share "
       "by the replay guard")
    ok(say_r(home_r, A, "key-a") == "accepted",
       "another registrar's agent still gets its share of the replay guard")
    # The replay guard's order: an agent that keeps talking does not pin the front.
    clk, home_r, peer_r, pids, cx_r, say_r = two_registrars(peer_window=60.0)
    say_r(home_r, A, "key-a")
    say_r(peer_r, *pids[0])
    say_r(peer_r, *pids[1])
    for i in range(5):
        clk.advance(50)
        say_r(home_r, A, "key-a", body=f"still here {i}")
    ok(say_r(peer_r, *pids[2]) == "accepted",
       "a registrar's share comes back while another registrar's agent keeps talking")
    # A tracked table smaller than the number of registrars cannot give shares.
    three = {REG: ref("reg-key"), "reg:peer": ref("reg2-key"), "reg:third": ref("reg-key")}
    ok(outcome_of(lambda: checker(world(), X, trusted=three, max_tracked_senders=2),
                  ValueError).startswith("refused:2 tracked senders cannot give each of 3"),
       "a checker whose table is smaller than the number of registrars is refused")
    ok(outcome_of(lambda: world(peers={"reg:peer": ref("reg2-key"),
                                       "reg:third": ref("reg-key")},
                                max_tracked_reporters=2),
                  ValueError).startswith("refused:2 tracked senders cannot give each of 3"),
       "a registrar whose reporter table is smaller than the number of registrars is refused")
    # The rate check's memory per sender is bounded whatever the sender's scope says.
    wm = world()
    register(wm, A, "key-a", "owner-a",
             scope(counterparties=(B,), max_messages=10_000_000, window=1e9))
    cm = checker(wm, B)
    got_m = set()
    for i in range(200):
        wm.clock.advance(1)
        got_m.add(cm.check(raw(wm, wm.reg.record_for(A), body=f"m{i}")).reason)
    buckets_m = len(cm._rates._entries[A][0])
    ok(got_m == {"accepted"} and buckets_m <= 33,
       f"a sender's rate history stays within 33 buckets however large its scope's window "
       f"({buckets_m} after 200 messages)")
    # And when its messages land in every step of the window, 33 is what it reaches:
    # the window is cut into 32 steps, and the oldest may be partly covered.
    wn = world()
    register(wn, A, "key-a", "owner-a",
             scope(counterparties=(B,), max_messages=10_000_000, window=64.0))
    cn = checker(wn, B)
    got_n, most = set(), 0
    for i in range(300):
        wn.clock.advance(1)
        got_n.add(cn.check(raw(wn, wn.reg.record_for(A), body=f"n{i}")).reason)
        most = max(most, len(cn._rates._entries[A][0]))
    ok(got_n == {"accepted"} and most == 33,
       f"a sender speaking in every step of its window is held in exactly 33 buckets "
       f"({most} at most over 300 messages)")
except Exception as _e:
    ok(False, f"[a flooding sender only fills its own quota] stopped early: {type(_e).__name__}: {_e}")

print("== wrong recipient ==")
try:
    vd = cc.check(raw(w, rec, to=B))
    ok(vd.outcome is Outcome.INVALID and vd.reason == "not_addressed_to_this_agent"
       and not vd.reportable, "a message for agent:b delivered to agent:c: refused")
except Exception as _e:
    ok(False, f"[wrong recipient] stopped early: {type(_e).__name__}: {_e}")

print("== revocation: fail closed ==")
try:
    good_rl = w.reg.revocation_list()
    cases = [
        ("source raises", lambda rid: (_ for _ in ()).throw(RuntimeError("down")),
         "revocation_source_failed"),
        ("not a list", lambda rid: {"suspended": []}, "revocation_list_malformed"),
        ("another registrar's list",
         lambda rid: RevocationList("reg:other", good_rl.serial, good_rl.issued_at,
                                    frozenset(), frozenset(), sig=good_rl.sig),
         "revocation_list_malformed"),
        ("bad signature",
         lambda rid: RevocationList(rid, good_rl.serial, good_rl.issued_at, frozenset(),
                                    frozenset(), sig="00" * 32), "revocation_signature_invalid"),
    ]
    for label, source, why in cases:
        vd = checker(w, B, revocations=source).check(raw(w, rec))
        ok(vd.outcome is Outcome.REVOCATION_UNAVAILABLE and vd.reason == why,
           f"{label}: REVOCATION_UNAVAILABLE ({why})")
    stale = w.reg.revocation_list()
    w.clock.advance(301)
    fresh_rec = w.reg.record_for(A)
    vd = checker(w, B, revocations=lambda rid: stale).check(raw(w, fresh_rec))
    ok(vd.outcome is Outcome.REVOCATION_UNAVAILABLE and vd.reason == "revocation_list_stale",
       "a list older than the maximum age: REVOCATION_UNAVAILABLE")
    rec_now = w.reg.record_for(A)
    w.clock.advance(150)
    future = w.reg.revocation_list()
    w.clock.advance(-150)
    vd = checker(w, B, revocations=lambda rid: future).check(raw(w, rec_now))
    ok(vd.outcome is Outcome.REVOCATION_UNAVAILABLE and vd.reason == "revocation_from_future",
       "a list dated in the future: REVOCATION_UNAVAILABLE")
    ok(checker(w, B).check(raw(w, w.reg.record_for(A))).outcome
       is Outcome.ACCEPTED, "control: a fresh signed list lets the message through")
except Exception as _e:
    ok(False, f"[revocation: fail closed] stopped early: {type(_e).__name__}: {_e}")

print("== revocation: no rollback ==")
try:
    w4 = world()
    register(w4, A, "key-a", "owner-a", scope())
    before = w4.reg.revocation_list()            # agent:a not listed
    w4.reg.revoke(agent_id=A, attestation=attest("ops", revoke_action(A)))
    after = w4.reg.revocation_list()             # agent:a listed
    served = [after, before]
    c4 = checker(w4, B, revocations=lambda rid: served.pop(0))
    rec_before = signed_record(w4)               # an ACTIVE record captured earlier
    vd = c4.check(raw(w4, rec_before))
    ok(vd.outcome is Outcome.REVOKED, "current list: the revoked agent is refused")
    vd = c4.check(raw(w4, rec_before))
    ok(vd.outcome is Outcome.REVOCATION_UNAVAILABLE and vd.reason == "revocation_rollback",
       "an older list that no longer names it: refused as a rollback")
except Exception as _e:
    ok(False, f"[revocation: no rollback] stopped early: {type(_e).__name__}: {_e}")

print("== a scope change reaches receivers, and versions only go up ==")
try:
    wn = world()
    wide_n = scope(actions=("chat", "payments:send"))
    rec_n1 = register(wn, A, "key-a", "owner-a", wide_n)
    register(wn, B, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
    cn = checker(wn, B, receiver_policy=ReceiverPolicy(
        {ANY_REGISTERED: frozenset({"chat", "payments:send"})}))
    held = wn.reg.record_for(A)
    wn.clock.advance(10)
    narrow_n = scope(actions=("chat",), version=2)
    ok(narrow_to(wn, A, "key-a", "owner-a", narrow_n) == "applied",
       "control: the owner narrows (removes payments:send)")
    vd = cn.check(raw(wn, held, action="payments:send", body="pay 900"))
    ok(vd.outcome is Outcome.EXPIRED and vd.reason == "record_superseded"
       and not vd.reportable, "the pre-narrowing record is refused at once, not reportable")
    ok(cn.check(raw(wn, wn.reg.record_for(A), action="chat")).outcome is Outcome.ACCEPTED,
       "control: the current record is accepted")
    wn.clock.advance(301)
    ok(A not in wn.reg.revocation_list().floors,
       "the floor leaves the list once every older record has expired")
    refused(lambda: narrow_to(wn, A, "key-a", "owner-a", scope(actions=("chat",), version=2)),
            RegistrarRefused, "scope_version_not_newer", "a change that does not raise the version")
    wv = world()
    s1 = scope(actions=("chat",))
    rec_v1 = register(wv, A, "key-a", "owner-a", s1)
    widen(wv, A, "key-a", "owner-a", scope(actions=("chat", "tasks:*"), version=2),
          ["alice", "bob"])
    wv.clock.advance(86_401)
    ok(wv.reg.record_for(A).scope.actions == frozenset({"chat", "tasks:*"}),
       "control: an approved widening landed")
    refused(lambda: wv.reg.request_scope_change(agent_id=A, new_scope=rec_v1.scope,
                                                new_scope_sig=rec_v1.scope_sig),
            RegistrarRefused, "scope_version_not_newer",
            "replaying the old signed scope cannot undo it")
    other_key_sig = HM.sign(KEYS["owner-a"], scope_payload(A, ref("key-d"), ref("owner-a"),
                                                           scope(version=3)))
    refused(lambda: wv.reg.request_scope_change(agent_id=A, new_scope=scope(version=3),
                                                new_scope_sig=other_key_sig),
            RegistrarRefused, "scope_not_signed_by_owner",
            "a scope signed for another agent key does not apply to this one")
except Exception as _e:
    ok(False, f"[a scope change reaches receivers, and versions only go up] stopped early: {type(_e).__name__}: {_e}")

print("== the gateway is the exit check ==")
try:
    w5 = world()
    register(w5, A, "key-a", "owner-a", scope(max_messages=3, window=60))
    register(w5, B, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
    g5 = gateway(w5, A, "key-a")
    ok(isinstance(g5.seal(recipient_id=B, action="chat", body="hi"), Envelope),
       "control: in-scope message sealed")
    for kw, why in [({"action": "purchase"}, "action_outside_scope"),
                    ({"recipient_id": C}, "recipient_outside_scope")]:
        args = {"recipient_id": B, "action": "chat", "body": "x", **kw}
        refused(lambda a=args: g5.seal(**a), GatewayRefused, why, f"gateway refuses {kw}")
    g5.seal(recipient_id=B, action="chat", body="2")
    g5.seal(recipient_id=B, action="chat", body="3")
    refused(lambda: g5.seal(recipient_id=B, action="chat", body="4"), GatewayRefused,
            "rate_limit_exceeded", "gateway refuses past the signed rate")
    captured5 = w5.reg.record_for(A)
    stale_gw = Gateway(agent_id=A, key=ref("key-a"), secret=KEYS["key-a"], scheme=HM,
                       record_source=lambda: captured5, recipient_registered=lambda r: True,
                       clock=w5.clock)
    w5.clock.advance(301)
    refused(lambda: stale_gw.seal(recipient_id=B, action="chat", body="x"), GatewayRefused,
            "record_expired", "gateway refuses once its record has expired")
    w5.reg.revoke(agent_id=A, attestation=attest("ops", revoke_action(A)))
    refused(lambda: gateway(w5, A, "key-a").seal(recipient_id=B, action="chat", body="x"),
            GatewayRefused, "record_not_active", "gateway refuses while its record is not active")
    register(w5, D, "key-d", "owner-c", scope(counterparties=(ANY_REGISTERED,)), principal="bob")
    boom = Gateway(agent_id=D, key=ref("key-d"), secret=KEYS["key-d"], scheme=HM,
                   record_source=lambda: w5.reg.record_for(D),
                   recipient_registered=lambda r: (_ for _ in ()).throw(RuntimeError()),
                   clock=w5.clock)
    refused(lambda: boom.seal(recipient_id=B, action="chat", body="x"), GatewayRefused,
            "recipient_not_registered",
            "registration lookup failing: the recipient counts as unregistered")
    g5b = gateway(w5, D, "key-d")
    for kw, label in (({"recipient_id": "not a valid id!"}, "a malformed recipient"),
                      ({"action": ""}, "an empty action"),
                      ({"body": "\ud800"}, "a body that is not valid Unicode")):
        args = {"recipient_id": B, "action": "chat", "body": "x", **kw}
        ok(outcome_of(lambda a=args: g5b.seal(**a), GatewayRefused)
           == "refused:malformed_request",
           f"{label}: the gateway refuses it, and raises nothing else")


    class DeadSigner(HmacSha256Scheme):
        def sign(self, secret, payload):
            raise RuntimeError("signing device offline")


    dead = Gateway(agent_id=D, key=ref("key-d"), secret=KEYS["key-d"], scheme=DeadSigner(),
                   record_source=lambda: w5.reg.record_for(D),
                   recipient_registered=w5.reg.is_registered, clock=w5.clock)
    ok(outcome_of(lambda: dead.seal(recipient_id=B, action="chat", body="x"), GatewayRefused)
       == "refused:signing_failed",
       "a signer that fails: the gateway refuses, and raises nothing else")


    class JunkSigner(HmacSha256Scheme):
        def sign(self, secret, payload):
            return b"\x00" * 64


    w6 = world()
    register(w6, A, "key-a", "owner-a", scope(max_messages=2, window=60))
    register(w6, B, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
    junk_gw = Gateway(agent_id=A, key=ref("key-a"), secret=KEYS["key-a"], scheme=JunkSigner(),
                      record_source=lambda: w6.reg.record_for(A),
                      recipient_registered=w6.reg.is_registered, clock=w6.clock)
    got6 = [outcome_of(lambda: junk_gw.seal(recipient_id=B, action="chat", body="x"),
                       GatewayRefused) for _ in range(3)]
    ok(got6 == ["refused:signing_failed"] * 3,
       "a signer returning bytes: the gateway refuses, and raises nothing else")
    junk_gw._scheme = HM
    got6 = [outcome_of(lambda: junk_gw.seal(recipient_id=B, action="chat", body="x"),
                       GatewayRefused) for _ in range(2)]
    ok(got6 == ["accepted", "accepted"], "failed signing spends no rate slot")
    bad6 = raw(w6, w6.reg.record_for(A), action="purchase", to=B)
    vd6 = checker(w6, B).check(bad6)
    for scheme6, label in ((JunkSigner(), "a signer returning bytes"),
                           (DeadSigner(), "a signer that fails")):
        g6 = Gateway(agent_id=B, key=ref("key-b"), secret=KEYS["key-b"], scheme=scheme6,
                     record_source=lambda: w6.reg.record_for(B),
                     recipient_registered=w6.reg.is_registered, clock=w6.clock)
        ok(outcome_of(lambda g=g6: g.sign_report(verdict=vd6, offending=bad6), GatewayRefused)
           == "refused:report_not_signable",
           f"sign_report with {label}: refused, and nothing else raised")
except Exception as _e:
    ok(False, f"[the gateway is the exit check] stopped early: {type(_e).__name__}: {_e}")

print("== the receiver decides its own access ==")
try:
    w14 = world()
    register(w14, A, "key-a", "owner-a", scope())
    register(w14, B, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
    ga14 = gateway(w14, A, "key-a")
    only_chat = ReceiverPolicy({A: frozenset({"chat"})})
    c14 = checker(w14, B, receiver_policy=only_chat)
    vd = c14.check(ga14.seal(recipient_id=B, action="tasks:homework", body="x"))
    ok(vd.outcome is Outcome.RECEIVER_REFUSED and vd.reason == "not_granted_by_receiver"
       and not vd.interaction_allowed and not vd.reportable,
       "inside the sender's scope but not granted by the receiver: refused, not reportable")
    ok(c14.check(ga14.seal(recipient_id=B, action="chat", body="x")).outcome
       is Outcome.ACCEPTED, "control: the action the receiver grants is accepted")
    vd = c14.check(raw(w14, w14.reg.record_for(A), action="purchase"))
    ok(vd.outcome is Outcome.OUT_OF_SCOPE and vd.reportable,
       "outside the sender's own scope: still OUT_OF_SCOPE and reportable")
    other_pol = checker(w14, B, receiver_policy=ReceiverPolicy(
        {f"{REG}/agent:zz": frozenset({"chat"})}))
    vd = other_pol.check(ga14.seal(recipient_id=B, action="chat", body="x"))
    ok(vd.outcome is Outcome.RECEIVER_REFUSED and vd.reason == "not_granted_by_receiver",
       "a grant to another sender does not cover this one")
    anyone = checker(w14, B, receiver_policy=ReceiverPolicy(
        {ANY_REGISTERED: frozenset({"tasks:*"})}))
    ok(anyone.check(ga14.seal(recipient_id=B, action="tasks:homework", body="x"))
       .outcome is Outcome.ACCEPTED, "control: a grant to any registered sender, by wildcard")


    def _policy_boom():
        raise RuntimeError("policy store down")


    for label, source in (("raises", _policy_boom),
                          ("returns a plain dict", lambda: {A: {"chat"}}),
                          ("returns None", lambda: None)):
        c = checker(w14, B, receiver_policy=source)
        vd = c.check(ga14.seal(recipient_id=B, action="chat", body="x"))
        ok(vd.outcome is Outcome.RECEIVER_REFUSED and vd.reason == "receiver_policy_unavailable"
           and not vd.reportable, f"a receiver policy source that {label}: refused")
    ok(checker(w14, B, receiver_policy=lambda: only_chat).check(
        ga14.seal(recipient_id=B, action="chat", body="x")).outcome
       is Outcome.ACCEPTED, "control: a source returning a real policy works")
    for label, build in (("no receiver policy", lambda: checker(w14, B, receiver_policy=None)),
                         ("actions as one string", lambda: ReceiverPolicy({A: "chat"})),
                         ("a bare wildcard", lambda: ReceiverPolicy({A: {"*"}})),
                         ("a malformed sender id", lambda: ReceiverPolicy({"a b": {"chat"}}))):
        refused(build, ValueError, None, f"refused at construction: {label}")
except Exception as _e:
    ok(False, f"[the receiver decides its own access] stopped early: {type(_e).__name__}: {_e}")

print("== admit(): a refused body never reaches the model ==")
try:
    env14 = ga14.seal(recipient_id=B, action="chat", body="hello model")
    v14, body14 = c14.admit(env14)
    ok(v14.outcome is Outcome.ACCEPTED and body14 == "hello model",
       "control: an accepted message's body is handed over")
    for label, env_ in (("the same message again", env14),
                        ("not granted by the receiver",
                         ga14.seal(recipient_id=B, action="tasks:homework", body="psst")),
                        ("out of scope", raw(w14, w14.reg.record_for(A),
                                             action="purchase", body="psst")),
                        ("a self-issued record", raw(w14, signed_record(
                            w14, registrar_id="reg:self", agent_id="reg:self/agent:a",
                            _signer=KEYS["key-a"]), body="psst"))):
        v_, body = c14.admit(env_)
        ok(v_.outcome is not Outcome.ACCEPTED and body is None,
           f"{label}: {v_.outcome.value}, body withheld")
    v_, body = c14.admit({"from": A, "body": "psst"})
    ok(v_.outcome is Outcome.UNTRUSTED and body is None, "not an envelope: body withheld")
except Exception as _e:
    ok(False, f"[admit(): a refused body never reaches the model] stopped early: {type(_e).__name__}: {_e}")

print("== malformed input is refused, never raised ==")
try:
    surrogate = json.loads('"\\ud800"')
    rec_m = w14.reg.record_for(A)
    for label, build in (
            ("a nonce with a lone surrogate",
             lambda: Envelope(A, B, "chat", "hi", surrogate, w14.clock(), rec_m)),
            ("a body with a lone surrogate",
             lambda: Envelope(A, B, "chat", surrogate, "n", w14.clock(), rec_m)),
            ("a record relay with a lone surrogate",
             lambda: RegistryRecord(**record_fields(w14, relay=surrogate))),
            ("a report nonce with a lone surrogate",
             lambda: ViolationReport(B, w14.reg.record_for(B), raw(w14, rec_m), "OUT_OF_SCOPE",
                                     w14.clock(), surrogate)),
            ("actions given as one string", lambda: Scope("chat", frozenset({B}), 2e9, 5, 60.0)),
            ("counterparties given as one string",
             lambda: Scope(frozenset({"chat"}), B, 2e9, 5, 60.0)),
            ("a revocation list naming one string",
             lambda: RevocationList(REG, 1, w14.clock(), A, frozenset())),
            ("a time too large for a float",
             lambda: Envelope(A, B, "chat", "hi", "n", 10 ** 400, rec_m)),
            ("a serial past 2**63 - 1",
             lambda: RegistryRecord(**record_fields(w14, serial=2 ** 63))),
            ("a record subclass inside an envelope",
             lambda: Envelope(A, B, "chat", "hi", "n", w14.clock(),
                              type("Rec", (RegistryRecord,), {})(**record_fields(w14))))):
        refused(build, ValueError, None, f"refused at construction: {label}")
    got_serial = outcome_of(lambda: RegistryRecord(**record_fields(w14, serial=2 ** 62)),
                            ValueError)
    ok(got_serial == "accepted", f"control: a serial of 2**62 is fine ({got_serial})")


    class LookAlike(str):
        def __hash__(self):
            return 7

        def __eq__(self, other):
            return True


    ok(type(KeyRef(LookAlike("key-a"), HM.name).key_id) is str,
       "a str subclass is kept only as a plain copy")
    genuine_rl = w4.reg.revocation_list()


    class RosyList(RevocationList):
        def payload(self):
            return genuine_rl.payload()


    rosy = RosyList(REG, genuine_rl.serial + 1000, genuine_rl.issued_at, frozenset(),
                    frozenset(), sig=genuine_rl.sig)
    vd = checker(w4, B, revocations=lambda rid: rosy).check(raw(w4, signed_record(w4)))
    ok(vd.outcome is Outcome.REVOCATION_UNAVAILABLE and vd.reason == "revocation_list_malformed",
       "a revocation-list subclass replaying a genuine signature: refused")
    ok(checker(w4, B).check(raw(w4, signed_record(w4))).outcome is Outcome.REVOKED,
       "control: the honest list says REVOKED")
    cm = checker(w14, B)
    cm._receiver_refusal = lambda env_: 1 / 0
    try:
        vd = cm.check(ga14.seal(recipient_id=B, action="chat", body="x"))
        ok(vd.outcome is Outcome.INVALID and vd.reason == "check_failed" and not vd.reportable,
           "a check that fails inside answers INVALID instead of raising")
    except Exception as e:
        ok(False, f"a check that fails inside answers INVALID instead of raising: it raised "
                  f"{type(e).__name__}")
    w14.reg._rederive = lambda env_: 1 / 0
    try:
        bad14 = raw(w14, w14.reg.record_for(A), action="purchase")
        res = w14.reg.submit_report(signed(gateway(w14, B, "key-b"),
                                           checker(w14, B).check(bad14), bad14))
        ok(not res.accepted and res.reason == "report_malformed",
           "a report that cannot be processed is refused instead of raising")
    except Exception as e:
        ok(False, f"a report that cannot be processed is refused instead of raising: it "
                  f"raised {type(e).__name__}")
except Exception as _e:
    ok(False, f"[malformed input is refused, never raised] stopped early: {type(_e).__name__}: {_e}")

print("== reports are re-derived, never taken on trust ==")
try:
    w6 = world()
    register(w6, A, "key-a", "owner-a", scope())
    register(w6, B, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
    gb, cb6 = gateway(w6, B, "key-b"), checker(w6, B)
    bad = raw(w6, w6.reg.record_for(A), action="purchase")
    vd = cb6.check(bad)
    res = w6.reg.submit_report(signed(gb, vd, bad))
    ok(res.accepted and res.reason == "OUT_OF_SCOPE", "a genuine violation report is accepted")
    ok(len(w6.relayed) == 1 and w6.relayed[0][0] == CONTACT
       and w6.relayed[0][1]["violation"] == "OUT_OF_SCOPE", "the owner is alerted through the relay")
    good_env = raw(w6, w6.reg.record_for(A))
    vd_good = cb6.check(good_env)
    refused(lambda: gb.sign_report(verdict=vd_good, offending=good_env), GatewayRefused,
            "verdict_not_reportable", "gateway will not sign a report for an accepted message")
    res = w6.reg.submit_report(lying_report(w6, raw(w6, w6.reg.record_for(A))))
    ok(not res.accepted and res.reason == "violation_not_reproduced",
       "a signed report about an in-scope message is rejected")
    tampered = raw(w6, w6.reg.record_for(A), action="purchase")
    tampered = Envelope(tampered.sender_id, tampered.recipient_id, tampered.action,
                        "edited after signing", tampered.nonce, tampered.sent_at,
                        tampered.record, tampered.sig)
    res = w6.reg.submit_report(lying_report(w6, tampered))
    ok(not res.accepted and res.reason == "violation_not_reproduced",
       "an offending message edited after signing proves nothing")
    register(w6, C, "key-c", "owner-c", scope(counterparties=(A,)))
    to_b = raw(w6, w6.reg.record_for(A), action="purchase")
    res = w6.reg.submit_report(lying_report(w6, to_b, reporter=C, key="key-c"))
    ok(not res.accepted and res.reason == "reporter_is_not_the_recipient",
       "only the addressed recipient may report a message")
except Exception as _e:
    ok(False, f"[reports are re-derived, never taken on trust] stopped early: {type(_e).__name__}: {_e}")

print("== a report of a sanctioned agent speaking is a sighting ==")
try:
    ws = world()
    register(ws, A, "key-a", "owner-a", scope())
    register(ws, B, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
    gbs, cbs = gateway(ws, B, "key-b"), checker(ws, B)
    violate(ws, gbs, cbs)
    ws.clock.advance(601)
    ws.reg.tick()
    ok(ws.reg.status_of(A) == SUSPENDED, "setup: agent:a suspended for silence")
    ws.clock.advance(700)
    speaking = raw(ws, ws.reg.record_for(A), body="I am still here")
    vd = cbs.check(speaking)
    ok(vd.outcome is Outcome.SUSPENDED and vd.reportable, "setup: the receiver refuses it")
    before_n = len(ws.relayed)
    res = ws.reg.submit_report(signed(gbs, vd, speaking))
    ok(res.accepted and res.reason == "sighting", "the report is accepted as a sighting")
    ok(len(ws.relayed) == before_n + 1 and ws.relayed[-1][1].get("sighting") == SUSPENDED,
       "the owner is told the agent is still talking")
    ok(len(ws.reg._agents[A].violations) == 1 and ws.reg.status_of(A) == SUSPENDED,
       "no new violation is recorded and nothing escalates")
    res = ws.reg.submit_report(signed(gbs, vd, speaking))
    ok(res.accepted and res.reason == "duplicate", "the same sighting again is a duplicate")
    reg_clock, gw_clock = Clock(1_000_000.0), Clock(1_000_000.0 - 30)
    wl = world(clock=reg_clock)
    register(wl, A, "key-a", "owner-a", scope())
    register(wl, B, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
    gal = gateway(wl, A, "key-a", clock=gw_clock)
    gbl, cbl = gateway(wl, B, "key-b"), checker(wl, B)
    violate(wl, gbl, cbl)
    for clk in (reg_clock, gw_clock):
        clk.advance(601)
    wl.reg.tick()
    lists_before = wl.reg.revocation_list()
    for clk in (reg_clock, gw_clock):
        clk.advance(99)
    setup(lambda: wl.reg.reinstate(agent_id=A, attestation=attest("ops", reinstate_action(
        A, wl.reg.sanction_of(A)))), "setup: the operator reinstates")
    for clk in (reg_clock, gw_clock):
        clk.advance(5)
    lagging = [gal.seal(recipient_id=B, action="chat", body=f"ok {i}") for i in range(3)]
    ok(all(cbl.check(m).outcome is Outcome.ACCEPTED for m in lagging),
       "setup: a reinstated agent whose clock lags 30 s is accepted")
    for i, m in enumerate(lagging):
        fake = Verdict(Outcome.SUSPENDED, "fabricated", m.sender_id, m.action, m.digest(), True)
        res = wl.reg.submit_report(signed(gbl, fake, m))
        ok(not res.accepted and res.reason == "status_not_reproduced",
           f"clock lag across a reinstatement, report {i + 1}: not a sighting")
    ok(wl.reg.status_of(A) == ACTIVE, "the reinstated agent stays active")
    bad_l = raw(wl, wl.reg.record_for(A), action="purchase")
    res = wl.reg.submit_report(signed(gbl, cbl.check(bad_l), bad_l))
    ok(res.accepted and res.reason == "OUT_OF_SCOPE",
       "status reports that did not reproduce were not held against the reporter")
    cbl_stale = checker(wl, B, revocations=lambda rid: lists_before)
    m_stale = gal.seal(recipient_id=B, action="chat", body="after reinstatement")
    vd = cbl_stale.check(m_stale)
    ok(vd.outcome is Outcome.SUSPENDED, "setup: a receiver with an older list still sees SUSPENDED")
    res = wl.reg.submit_report(signed(gbl, vd, m_stale))
    ok(not res.accepted and res.reason == "status_not_reproduced",
       "its honest report is refused without counting against it")
    few = RegistrarPolicy(record_ttl_seconds=300, ack_seconds=600, repeat_threshold=3,
                          repeat_window_seconds=3600, cooling_off_seconds=86400,
                          max_reports_per_window=2, report_window_seconds=600,
                          false_report_limit=3, evidence_max_age_seconds=900)
    wsc = world(policy=few)
    register(wsc, A, "key-a", "owner-a", scope(counterparties=(B, C, D)))
    register(wsc, B, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
    register(wsc, C, "key-c", "owner-c", scope(counterparties=(A,)), principal="bob")
    register(wsc, D, "key-d", "owner-c", scope(counterparties=(A,)), principal="bob")
    wsc.reg.revoke(agent_id=A, attestation=attest("ops", revoke_action(A)))
    wsc.clock.advance(700)


    def sighting(rid, key, body):
        m = raw(wsc, wsc.reg.record_for(A), to=rid, body=body)
        return wsc.reg.submit_report(signed(gateway(wsc, rid, key), checker(wsc, rid).check(m),
                                            m)).reason


    n_relayed = len(wsc.relayed)
    got = [sighting(r, k, f"still here {i}")
           for i, (r, k) in enumerate(((B, "key-b"), (C, "key-c"), (D, "key-d")))]
    ok(got == ["sighting", "sighting", "sighting_not_relayed"],
       "a revoked agent that keeps talking is relayed at most max_reports_per_window times "
       "per window")
    ok(len(wsc.relayed) == n_relayed + 2
       and sum(e["event"] == "sighting" for e in wsc.reg.transparency_log()) == 2,
       "the capped sighting is neither relayed nor logged")
    wsc.clock.advance(601)
    ok(sighting(B, "key-b", "and still here") == "sighting",
       "control: in the next window the owner hears about it again")
except Exception as _e:
    ok(False, f"[a report of a sanctioned agent speaking is a sighting] stopped early: {type(_e).__name__}: {_e}")

print("== false reports count against the reporter ==")
try:
    w7 = world()
    register(w7, A, "key-a", "owner-a", scope())
    register(w7, B, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
    for i in range(3):
        res = w7.reg.submit_report(lying_report(w7, raw(w7, w7.reg.record_for(A))))
        ok(res.reason == "violation_not_reproduced", f"false report {i + 1} rejected")
    real = raw(w7, w7.reg.record_for(A), action="purchase")
    res = w7.reg.submit_report(lying_report(w7, real))
    ok(not res.accepted and res.reason == "reporter_muted",
       "at the limit, even a true report from this reporter is refused")
    w7.clock.advance(601)
    real = raw(w7, w7.reg.record_for(A), action="purchase")
    res = w7.reg.submit_report(lying_report(w7, real))
    ok(res.accepted, "control: after the window the reporter is heard again")
    wo = world()
    register(wo, A, "key-a", "owner-a", scope())
    register(wo, B, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
    foreign = signed_record(wo, registrar_id="reg:other", agent_id="reg:other/agent:a",
                            _signer=KEYS["reg2-key"])
    for i in range(3):
        res = wo.reg.submit_report(lying_report(wo, raw(wo, foreign, sender="reg:other/agent:a",
                                                        action="purchase")))
        ok(not res.accepted and res.reason == "not_registered_here",
           f"a report about another registrar's agent {i + 1}: refused, not counted")
    res = wo.reg.submit_report(lying_report(wo, raw(wo, wo.reg.record_for(A), action="purchase")))
    ok(res.accepted, "control: those did not mute the reporter")
except Exception as _e:
    ok(False, f"[false reports count against the reporter] stopped early: {type(_e).__name__}: {_e}")

print("== the owner's contact never leaves the registry except through the relay ==")
try:
    surfaces = [repr(w6.reg.record_for(A)), json.dumps(w6.reg.transparency_log(), default=str),
                repr(w6.reg.revocation_list()), repr(w6.reg.signed_log_head()),
                repr(res), repr(vd), repr(w6.reg.status_of(A)), repr(w6.reg.sanction_of(A))]
    ok(all(CONTACT not in s for s in surfaces),
       "contact absent from records, log, lists, head, results and verdicts")
    ok(any(c_ == CONTACT for c_, _ in w6.relayed), "control: the relay did receive it")
except Exception as _e:
    ok(False, f"[the owner's contact never leaves the registry except through the relay] stopped early: {type(_e).__name__}: {_e}")

print("== silence suspends; acknowledgement stops the clock; repeats suspend now ==")
try:
    w8 = world()
    register(w8, A, "key-a", "owner-a", scope())
    register(w8, B, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
    gb8, cb8 = gateway(w8, B, "key-b"), checker(w8, B)
    violate(w8, gb8, cb8)
    w8.clock.advance(599)
    w8.reg.tick()
    ok(w8.reg.status_of(A) == ACTIVE, "before the deadline: still active")
    w8.clock.advance(2)
    w8.reg.tick()
    ok(w8.reg.status_of(A) == SUSPENDED, "deadline passed with no acknowledgement: suspended")
    vd = cb8.check(raw(w8, signed_record(w8)))
    ok(vd.outcome is Outcome.SUSPENDED, "receivers refuse the suspended agent")
    w9 = world()
    register(w9, A, "key-a", "owner-a", scope())
    register(w9, B, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
    gb9, cb9 = gateway(w9, B, "key-b"), checker(w9, B)
    violate(w9, gb9, cb9)
    vid9 = w9.relayed[-1][1]["acknowledge_violation"]
    refused(lambda: w9.reg.acknowledge(agent_id=A, attestation=attest("bob", ack_action(A, vid9))),
            RegistrarRefused, "acknowledgement_needs_the_attested_owner",
            "only the owner can acknowledge")
    refused(lambda: w9.reg.acknowledge(agent_id=A, attestation=attest(
        "alice", ack_action(A, "0" * 64))), RegistrarRefused,
        "acknowledgement_needs_the_attested_owner",
        "an acknowledgement naming another violation is refused")
    setup(lambda: w9.reg.acknowledge(agent_id=A, attestation=attest("alice", ack_action(
        A, vid9))), "acknowledged by the owner")
    w9.clock.advance(700)
    w9.reg.tick()
    ok(w9.reg.status_of(A) == ACTIVE, "acknowledged by the owner: not suspended")
    violate(w9, gb9, cb9, body="2")
    ok(w9.reg.status_of(A) == ACTIVE, "second violation: still active")
    violate(w9, gb9, cb9, body="3")
    ok(w9.reg.status_of(A) == SUSPENDED, "third violation in the window: suspended at once")
except Exception as _e:
    ok(False, f"[silence suspends; acknowledgement stops the clock; repeats suspend now] stopped early: {type(_e).__name__}: {_e}")

print("== sanctions apply first ==")
try:
    wa = world()
    register(wa, A, "key-a", "owner-a", scope())
    register(wa, B, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
    gba, cba = gateway(wa, B, "key-b"), checker(wa, B)
    violate(wa, gba, cba)
    vid_a = wa.relayed[-1][1]["acknowledge_violation"]
    wa.clock.advance(700)
    refused(lambda: wa.reg.acknowledge(agent_id=A, attestation=attest("alice", ack_action(
        A, vid_a))), RegistrarRefused, "nothing_to_acknowledge",
        "an acknowledgement after the deadline, with nothing run in between, is too late")
    ok(wa.reg.status_of(A) == SUSPENDED, "the suspension stands")
    wb = world()
    register(wb, A, "key-a", "owner-a", scope(actions=("chat",)))
    register(wb, B, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
    gbb, cbb = gateway(wb, B, "key-b"), checker(wb, B)
    wide_b = scope(actions=("chat", "payments:send"), version=2)
    ok(widen(wb, A, "key-a", "owner-a", wide_b, ["alice", "bob"]) == "pending",
       "setup: a widening is pending")
    wb.clock.advance(85_000)
    violate(wb, gbb, cbb)
    wb.clock.advance(601)
    wb.clock.advance(800)
    wb.reg.tick()
    ok(wb.reg.status_of(A) == SUSPENDED
       and wb.reg.record_for(A).scope.actions == frozenset({"chat"}),
       "a deadline that passed before the widening fell due wins: suspended, not widened")
    ok(any(e_.get("event") == "widening_dropped" for e_ in wb.reg.transparency_log()),
       "the dropped widening is on the public log")
    setup(lambda: wb.reg.reinstate(agent_id=A, attestation=attest("ops", reinstate_action(
        A, wb.reg.sanction_of(A)))), "setup: the operator reinstates")
    ok(wb.reg.record_for(A).scope.actions == frozenset({"chat"}),
       "reinstatement does not bring the widening back")
    wc = world()
    register(wc, A, "key-a", "owner-a", scope(actions=("chat",)))
    register(wc, B, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
    gbc, cbc = gateway(wc, B, "key-b"), checker(wc, B)
    widen(wc, A, "key-a", "owner-a", wide_b, ["alice", "bob"])
    for i in range(3):
        violate(wc, gbc, cbc, body=f"r{i}")
    ok(wc.reg.status_of(A) == SUSPENDED, "setup: three violations suspend at once")
    setup(lambda: wc.reg.reinstate(agent_id=A, attestation=attest("ops", reinstate_action(
        A, wc.reg.sanction_of(A)))), "setup: the operator reinstates")
    wc.clock.advance(86_401)
    ok(wc.reg.record_for(A).scope.actions == frozenset({"chat"}),
       "a suspension ends a pending widening even if lifted before anything else ran")


    class Cancelled(BaseException):
        pass


    def cancelled_relay(contact, notice):
        raise Cancelled()


    wm = world(relay=cancelled_relay)
    register(wm, A, "key-a", "owner-a", scope())
    register(wm, B, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
    gbm, cbm = gateway(wm, B, "key-b"), checker(wm, B)
    escaped = 0
    for i in range(3):
        env_m = raw(wm, wm.reg.record_for(A), action="purchase", body=f"v{i}")
        rep_m = signed(gbm, cbm.check(env_m), env_m)
        try:
            wm.reg.submit_report(rep_m)
        except Cancelled:
            escaped += 1
        if i == 0:
            ok(wm.reg._agents[A].ack_deadline is not None,
               "the deadline is set before the owner is notified")
    ok(escaped == 3, "setup: the relay's BaseException reached the caller each time")
    ok(wm.reg.status_of(A) == SUSPENDED, "a relay that never returns cannot stop the repeat suspension")


    # Whatever the registrar gives out reflects a deadline that has passed, without
    # waiting for some other call to apply it.
    def overdue():
        w_ = world()
        register(w_, A, "key-a", "owner-a", scope())
        register(w_, B, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
        violate(w_, gateway(w_, B, "key-b"), checker(w_, B))
        w_.clock.advance(601)
        return w_


    def suspended_in(log):
        return any(e_.get("event") == "status" and e_.get("agent_id") == A
                   and e_.get("status") == SUSPENDED for e_ in log)


    wl = overdue()
    ok(suspended_in(wl.reg.transparency_log()),
       "the public log shows a suspension that fell due, with nothing else run since")
    wl = overdue()
    entries_before = len(wl.reg._log.chain)
    head_l = wl.reg.signed_log_head()
    ok(head_l["length"] == entries_before + 1 and suspended_in(wl.reg._log.chain),
       "the signed head covers a suspension that fell due, with nothing else run since")
    wl = overdue()
    ok(wl.reg.record_for(A).status == SUSPENDED,
       "a record given out after the deadline says SUSPENDED")
    wl = overdue()
    ok(A in wl.reg.revocation_list().suspended,
       "a revocation list given out after the deadline lists the agent")
    wl = overdue()
    wl.clock.t = float("nan")
    try:
        log_l, how = wl.reg.transparency_log(), "returned"
    except Exception as e_:
        log_l, how = None, f"raised:{type(e_).__name__}"
    ok(how == "returned" and len(log_l) == len(wl.reg._log.chain) and not suspended_in(log_l),
       f"control: with no readable clock the log is still given out, as it stands ({how})")
except Exception as _e:
    ok(False, f"[sanctions apply first] stopped early: {type(_e).__name__}: {_e}")

print("== the sanctioned party cannot lift its own sanction ==")
try:
    sanction9 = w9.reg.sanction_of(A)
    for who, why in [("alice", "owner"), ("bob", "not an operator")]:
        refused(lambda who_=who: w9.reg.reinstate(agent_id=A, attestation=attest(
            who_, reinstate_action(A, sanction9))), RegistrarRefused,
            "reinstatement_needs_an_operator_who_is_not_the_owner", f"{who} ({why}) cannot reinstate")
    setup(lambda: w9.reg.reinstate(agent_id=A, attestation=attest("ops", reinstate_action(
        A, sanction9))), "control: an operator who is not the owner can")
    ok(w9.reg.status_of(A) == ACTIVE, "control: an operator who is not the owner can")
    violate(w9, gb9, cb9, body="after reinstatement")
    ok(w9.reg.status_of(A) == ACTIVE, "reinstatement starts the repeat count afresh")
    w9.reg._set_status(A, SUSPENDED, "test", w9.clock())
    refused(lambda: w9.reg.reinstate(agent_id=A, attestation=attest(
        "ops", reinstate_action(A, sanction9))), RegistrarRefused,
        "reinstatement_needs_an_operator_who_is_not_the_owner",
        "a reinstatement naming an earlier sanction is refused")
    setup(lambda: w9.reg.reinstate(agent_id=A, attestation=attest("ops", reinstate_action(
        A, w9.reg.sanction_of(A)))), "control: naming the current sanction works")
    ok(w9.reg.status_of(A) == ACTIVE, "control: naming the current sanction works")
    register(w9, OPS_BOT, "key-c", "owner-c", scope(), principal="ops")
    w9.reg._set_status(OPS_BOT, SUSPENDED, "test", w9.clock())
    refused(lambda: w9.reg.reinstate(agent_id=OPS_BOT, attestation=attest(
        "ops", reinstate_action(OPS_BOT, w9.reg.sanction_of(OPS_BOT)))), RegistrarRefused,
        "reinstatement_needs_an_operator_who_is_not_the_owner",
        "an operator who owns the agent cannot reinstate it either")
except Exception as _e:
    ok(False, f"[the sanctioned party cannot lift its own sanction] stopped early: {type(_e).__name__}: {_e}")

print("== every approval names what it approves ==")
try:
    wh = world()
    register(wh, A, "key-a", "owner-a", scope(actions=("chat",)))
    asked = scope(actions=("chat", "calendar:read"), version=2)
    actual = scope(actions=("chat", "payments:send"), version=2)
    asked_sig = sign_scope("owner-a", A, "key-a", asked)
    actual_sig = sign_scope("owner-a", A, "key-a", actual)
    refused(lambda: wh.reg.request_scope_change(
        agent_id=A, new_scope=actual, new_scope_sig=actual_sig,
        attestations=[attest("alice", widen_action(A, actual, actual_sig)),
                      attest("bob", widen_action(A, asked, asked_sig))]),
        RegistrarRefused, "widening_needs_owner_and_a_second_human",
        "the second human's approval of a different scope does not count")
    ok(widen(wh, A, "key-a", "owner-a", asked, ["alice", "bob"]) == "pending",
       "control: both approving the same scope")
    setup(lambda: wh.reg.cancel_widening(agent_id=A, attestation=attest(
        "bob", cancel_widen_action(A, asked, asked_sig))), "an approver can withdraw")
    wh.clock.advance(86_401)
    ok(wh.reg.record_for(A).scope.actions == frozenset({"chat"}),
       "an approver can withdraw: the widening never lands")
    refused(lambda: wh.reg.cancel_widening(agent_id=A, attestation=attest(
        "mallory", cancel_widen_action(A, asked, asked_sig))), RegistrarRefused,
        "no_pending_widening", "nothing left to cancel")
    wr3 = world()
    x_scope = scope(actions=("chat", "payments:send"), counterparties=(ANY_REGISTERED,),
                    max_messages=10_000, window=1.0)
    alice_ok = attest("alice", register_action(X, ref("key-a"), ref("owner-a"), x_scope,
                                               sign_scope("owner-a", X, "key-a", x_scope)))
    refused(lambda: wr3.reg.register(agent_id=X, agent_key=ref("key-a"), owner_key=ref("key-a2"),
                                     scope=x_scope, scope_sig=sign_scope("key-a2", X, "key-a",
                                                                         x_scope),
                                     contact="agent-x-inbox", owner_attestation=alice_ok),
            RegistrarRefused, "owner_not_attested_human",
            "an owner's approval cannot be spent on an owner key she never named")
    ok(isinstance(setup(lambda: register(wr3, X, "key-a", "owner-a", x_scope),
                        "control: the registration she did approve"), RegistryRecord),
       "control: the registration she did approve")
except Exception as _e:
    ok(False, f"[every approval names what it approves] stopped early: {type(_e).__name__}: {_e}")

print("== an attestation is read once ==")
try:
    ATT_FIELDS = ("principal", "action", "issued_at", "expires_at", "nonce", "sig")
    NOT_OPS = "reinstatement_needs_an_operator_who_is_not_the_owner"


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
            return real


    def two_faced(att, want):
        t = TwoFaced(**{f: getattr(att, f) for f in ATT_FIELDS})
        object.__getattribute__(t, "__dict__")["_want"] = want
        return t


    def altered(att, **fields):
        # The exact class, with fields swapped after it was built.
        for name, value in fields.items():
            object.__setattr__(att, name, value)
        return att


    class Plain(hi.HumanAttestation):
        pass


    class Lazy:
        @property
        def __class__(self):
            raise RuntimeError("lazy proxy could not be resolved")


    class Liar(str):
        # Compares equal to anything.
        def __eq__(self, other):
            return True

        def __ne__(self, other):
            return False

        __hash__ = str.__hash__


    class Forever(float):
        # Never compares as past.
        def __le__(self, other):
            return False

        def __lt__(self, other):
            return False


    class Sub(str):
        pass


    class SubF(float):
        pass


    wq = world()
    register(wq, A, "key-a", "owner-a", scope())
    wq.reg._set_status(A, SUSPENDED, "test", wq.clock())
    sid = wq.reg.sanction_of(A)
    want = reinstate_action(A, sid)


    def reinstate_with(att):
        return lambda: wq.reg.reinstate(agent_id=A, attestation=att)


    spent = attest("ops", revoke_action(B))
    ok(hi.is_human(spent, action=revoke_action(B), attestation_required=True) is True,
       "setup: an operator's approval of something else, already used")
    refused(reinstate_with(two_faced(spent, want)), RegistrarRefused, NOT_OPS,
            "a subclass that shows the signed action to the signature check and another "
            "to the comparison")
    genuine = attest("ops", want)
    refused(reinstate_with(Plain(**{f: getattr(genuine, f) for f in ATT_FIELDS})),
            RegistrarRefused, NOT_OPS,
            "a HumanAttestation subclass, even one carrying a genuine approval")


    class Renamed(hi.HumanAttestation):
        # Genuine in every field it holds; names an operator whenever it is asked
        # who signed.
        def __getattribute__(self, name):
            if name == "principal":
                return "ops"
            return object.__getattribute__(self, name)


    # On a registrar of its own, so nothing tried above decides what this one does.
    wn = world()
    register(wn, A, "key-a", "owner-a", scope())
    wn.reg._set_status(A, SUSPENDED, "test", wn.clock())
    by_bob = attest("bob", reinstate_action(A, wn.reg.sanction_of(A)))
    refused(lambda: wn.reg.reinstate(
        agent_id=A, attestation=Renamed(**{f: getattr(by_bob, f) for f in ATT_FIELDS})),
        RegistrarRefused, NOT_OPS,
        "a subclass carrying a non-operator's genuine approval cannot pass as an operator")
    ok(wn.reg.status_of(A) == SUSPENDED, "and the agent it named stays suspended")
    got = outcome_of(reinstate_with(Lazy()), RegistrarRefused)
    ok(got == "refused:" + NOT_OPS,
       f"an object that fails when inspected is refused, not a crash ({got})")
    other = attest("ops", revoke_action(B))
    refused(reinstate_with(altered(other, action=Liar(other.action))), RegistrarRefused,
            NOT_OPS, "the exact class with an action that claims to equal anything")
    expired = hi.HumanAttestation.issue(HUMAN_KEYS["ops"], principal="ops", action=want,
                                        ttl_seconds=60, nonce="expired-ops",
                                        now=time.time() - 3600)
    refused(reinstate_with(altered(expired, expires_at=Forever(expired.expires_at))),
            RegistrarRefused, NOT_OPS,
            "an expired approval whose expiry never compares as past")
    timeless = hi.HumanAttestation.issue(HUMAN_KEYS["ops"], principal="ops", action=want,
                                         ttl_seconds=60, nonce="timeless-ops",
                                         now=float("nan"))
    refused(reinstate_with(timeless), RegistrarRefused, NOT_OPS,
            "an approval signed with times that are not numbers (it would never expire)")
    huge = attest("ops", want)
    got = outcome_of(reinstate_with(altered(huge, issued_at=10 ** 400)), RegistrarRefused)
    ok(got == "refused:" + NOT_OPS,
       f"an approval with an oversized time is refused, not a crash ({got})")
    for name in ATT_FIELDS:
        good = attest("ops", want)
        wrap = SubF if name in ("issued_at", "expires_at") else Sub
        refused(reinstate_with(altered(good, **{name: wrap(getattr(good, name))})),
                RegistrarRefused, NOT_OPS,
                f"a genuine approval whose {name} is a subclass instance")
    ok(wq.reg.status_of(A) == SUSPENDED, "after all of that the agent is still suspended")
    setup(reinstate_with(genuine), "control: the genuine approval itself, the exact class, works")
    ok(wq.reg.status_of(A) == ACTIVE, "control: the genuine approval itself, the exact class, works")
    # Enrolment is where Rule 0 stands or falls, so the same trick is tried there.
    wr4 = world()
    sc4 = scope()
    sig4 = sign_scope("owner-a", A, "key-a", sc4)
    act4 = register_action(A, ref("key-a"), ref("owner-a"), sc4, sig4)
    old = attest("alice", "some_other_approval")
    ok(hi.is_human(old, action="some_other_approval", attestation_required=True) is True,
       "setup: an owner's approval of something else, already used")
    refused(lambda: wr4.reg.register(agent_id=A, agent_key=ref("key-a"),
                                     owner_key=ref("owner-a"), scope=sc4, scope_sig=sig4,
                                     contact=CONTACT, owner_attestation=two_faced(old, act4)),
            RegistrarRefused, "owner_not_attested_human",
            "the same subclass cannot enrol an agent")
    ok(wr4.reg.is_registered(A) is False, "and nothing was registered")
    # Every approval is pinned to ATTESTED, whatever mode the process was set up in.
    wq.reg._set_status(A, SUSPENDED, "test", wq.clock())
    hi.set_verifier(None)
    hi.register_human_principal("ops")
    try:
        ok(hi.mode() == "REGISTERED" and hi.is_human("ops") is True,
           "setup: in REGISTERED mode a bare registered name passes is_human")
        got = outcome_of(lambda: wq.reg.reinstate(agent_id=A, attestation="ops"),
                         RegistrarRefused)
        ok(got == "refused:" + NOT_OPS and wq.reg.status_of(A) == SUSPENDED,
           f"REGISTERED mode: an operator's bare name still cannot reinstate ({got})")
    finally:
        hi.reset_policy()
        hi.set_verifier(v)
    ok(hi.mode() == "ATTESTED", "setup restored: ATTESTED")
    setup(lambda: wq.reg.reinstate(agent_id=A, attestation=attest(
        "ops", reinstate_action(A, wq.reg.sanction_of(A)))),
        "control: back in ATTESTED mode, a signed approval reinstates")
    ok(wq.reg.status_of(A) == ACTIVE, "control: back in ATTESTED mode, a signed approval reinstates")
except Exception as _e:
    ok(False, f"[an attestation is read once] stopped early: {type(_e).__name__}: {_e}")

print("== widening needs two humans and a cooling-off; narrowing applies at once ==")
try:
    w10 = world()
    register(w10, A, "key-a", "owner-a", scope())
    narrow = scope(actions=("chat",), version=2)
    res = narrow_to(w10, A, "key-a", "owner-a", narrow)
    ok(res == "applied" and w10.reg.record_for(A).scope == narrow,
       "narrowing signed by the owner key applies at once")
    wide = scope(actions=("chat", "purchase"), version=3)
    wide_sig = sign_scope("owner-a", A, "key-a", wide)
    W = widen_action(A, wide, wide_sig)
    for label, atts in [("owner alone", [attest("alice", W)]),
                        ("owner twice", [attest("alice", W), attest("alice", W)]),
                        ("two humans without the owner", [attest("bob", W), attest("ops", W)]),
                        ("owner plus a bare label", [attest("alice", W), "bob"])]:
        refused(lambda a=atts: w10.reg.request_scope_change(
            agent_id=A, new_scope=wide, new_scope_sig=wide_sig, attestations=a),
            RegistrarRefused, "widening_needs_owner_and_a_second_human", f"refused: {label}")
    agent_signed = HM.sign(KEYS["key-a"], scope_payload(A, ref("key-a"), ref("owner-a"), wide))
    refused(lambda: w10.reg.request_scope_change(
        agent_id=A, new_scope=wide, new_scope_sig=agent_signed,
        attestations=[attest("alice", widen_action(A, wide, agent_signed)),
                      attest("bob", widen_action(A, wide, agent_signed))]),
        RegistrarRefused, "scope_not_signed_by_owner", "a widening the agent signed is refused")
    res = w10.reg.request_scope_change(agent_id=A, new_scope=wide, new_scope_sig=wide_sig,
                                       attestations=[attest("alice", W), attest("bob", W)])
    ok(res == "pending", "owner plus a second human: pending")
    ok(w10.reg.record_for(A).scope == narrow, "during cooling-off the old scope still rules")
    ok(any(e_.get("event") == "widening_pending" for e_ in w10.reg.transparency_log()),
       "the pending widening is public from the moment it is requested")
    w10.clock.advance(86_401)
    ok(w10.reg.record_for(A).scope == wide, "after cooling-off the wider scope applies")
    w11 = world()
    register(w11, A, "key-a", "owner-a", scope(actions=("chat",)))
    widen(w11, A, "key-a", "owner-a", scope(actions=("chat", "purchase"), version=2),
          ["alice", "bob"])
    w11.reg.revoke(agent_id=A, attestation=attest("ops", revoke_action(A)))
    w11.clock.advance(86_401)
    w11.reg.tick()
    ok(w11.reg.record_for(A).scope.actions == frozenset({"chat"}),
       "a widening approved before a sanction does not land during it")
    wk = world()
    register(wk, A, "key-a", "owner-a", scope(counterparties=(ANY_REGISTERED,)))
    old_k = wk.reg.record_for(A).scope
    named_k = scope(counterparties=(f"{REG}/agent:s", f"{REG}/agent:unregistered"), version=2)
    ok(not named_k.is_within(old_k), "a named counterparty is not narrower than any registered agent")
    refused(lambda: narrow_to(wk, A, "key-a", "owner-a", named_k), RegistrarRefused,
            "widening_needs_owner_and_a_second_human",
            "so trading @registered for names needs two humans")
    ok(scope(counterparties=(B,), version=2).is_within(scope(counterparties=(B, C))),
       "control: dropping a named counterparty is a narrowing")
    wall, mono = Clock(1_000_000.0), Clock(500.0)
    wt = world(clock=wall, mono=mono)
    register(wt, A, "key-a", "owner-a", scope(actions=("chat",)))
    widen(wt, A, "key-a", "owner-a", scope(actions=("chat", "purchase"), version=2),
          ["alice", "bob"])
    wall.advance(86_401)
    wt.reg.tick()
    ok(wt.reg.record_for(A).scope.actions == frozenset({"chat"}),
       "a wall clock stepped forward a day does not land a widening")
    mono.advance(86_401)
    wt.reg.tick()
    ok(wt.reg.record_for(A).scope.actions == frozenset({"chat", "purchase"}),
       "control: once real time has passed too, it lands")
    wd = world()
    register(wd, A, "key-a", "owner-a", scope(actions=("chat",)))
    widen(wd, A, "key-a", "owner-a", scope(actions=("chat", "tasks:*"), version=2),
          ["alice", "bob"])
    narrow_to(wd, A, "key-a", "owner-a", scope(actions=("chat",), max_messages=10, version=3))
    wd.clock.advance(86_401)
    ok(wd.reg.record_for(A).scope.actions == frozenset({"chat"})
       and wd.reg.record_for(A).scope.max_messages == 10,
       "a later narrowing ends an earlier pending widening")
except Exception as _e:
    ok(False, f"[widening needs two humans and a cooling-off; narrowing applies at once] stopped early: {type(_e).__name__}: {_e}")

print("== registration refuses self-authorization ==")
try:
    w12 = world()
    good_sig12 = sign_scope("owner-a", X, "key-a", scope())
    cases = [
        ("owner key equal to agent key", dict(owner_key=ref("key-a"),
         scope_sig=HM.sign(KEYS["key-a"], scope_payload(X, ref("key-a"), ref("key-a"), scope()))),
         "owner_key_is_agent_key"),
        ("scope signed by the agent", dict(
            scope_sig=HM.sign(KEYS["key-a"], scope_payload(X, ref("key-a"), ref("owner-a"),
                                                           scope()))),
         "scope_not_signed_by_owner"),
        ("scope signature invalid", dict(scope_sig="00" * 32), "scope_not_signed_by_owner"),
        ("a bare name instead of an attestation", dict(owner_attestation="alice"),
         "owner_not_attested_human"),
        ("an attestation for another agent", dict(owner_attestation=attest(
            "alice", register_action(f"{REG}/agent:other", ref("key-a"), ref("owner-a"),
                                     scope(), good_sig12))), "owner_not_attested_human"),
    ]
    for label, over, why in cases:
        args = dict(agent_id=X, agent_key=ref("key-a"), owner_key=ref("owner-a"),
                    scope=scope(), scope_sig=good_sig12, contact=CONTACT,
                    owner_attestation=attest("alice", register_action(
                        X, ref("key-a"), ref("owner-a"), scope(), good_sig12)))
        args.update(over)
        refused(lambda a=args: w12.reg.register(**a), RegistrarRefused, why,
                f"refused: {label} ({why})")
    ok(isinstance(register(w12, X, "key-a", "owner-a", scope()), RegistryRecord),
       "control: a properly signed, attested registration succeeds")
except Exception as _e:
    ok(False, f"[registration refuses self-authorization] stopped early: {type(_e).__name__}: {_e}")

print("== keys are never reused ==")
try:
    wu = world()
    register(wu, A, "key-a", "owner-a", scope(actions=("chat",)))
    register(wu, B, "key-b", "owner-b", scope(counterparties=(ANY_REGISTERED,)), principal="bob")
    wu.reg.revoke(agent_id=A, attestation=attest("ops", revoke_action(A)))
    refused(lambda: register(wu, f"{REG}/agent:a-v2", "key-a", "owner-a",
                             scope(actions=("chat", "payments:send"))),
            RegistrarRefused, "key_already_registered",
            "a revoked agent's key cannot come back under a new name")
    refused(lambda: register(wu, Z, "key-c", "key-b", scope(), principal="mallory"),
            RegistrarRefused, "key_already_registered",
            "another agent's key cannot be anyone's owner key")
    refused(lambda: register(wu, Z, "owner-b", "owner-c", scope(), principal="mallory"),
            RegistrarRefused, "key_already_registered", "an owner key cannot become an agent key")
    ok(isinstance(register(wu, C, "key-c", "owner-b", scope(), principal="bob"), RegistryRecord),
       "control: one owner key may stand behind a second agent")
    orig_sign = wu.reg._sign_record
    wu.reg._sign_record = lambda *a: (_ for _ in ()).throw(RuntimeError("signer down"))
    refused(lambda: register(wu, D, "key-d", "owner-c", scope(), principal="bob"),
            RuntimeError, "signer down", "setup: signing the new record fails")
    wu.reg._sign_record = orig_sign
    ok(D not in wu.reg._agents and isinstance(register(wu, D, "key-d", "owner-c", scope(),
                                                       principal="bob"), RegistryRecord),
       "a registration that failed to sign left nothing behind")
except Exception as _e:
    ok(False, f"[keys are never reused] stopped early: {type(_e).__name__}: {_e}")

print("== evidence has a shelf life; duplicate memory is bounded ==")
try:
    w16 = world()
    register(w16, A, "key-a", "owner-a", scope())
    register(w16, B, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
    gb16, cb16 = gateway(w16, B, "key-b"), checker(w16, B)
    bad16 = raw(w16, w16.reg.record_for(A), action="purchase")
    vd16 = cb16.check(bad16)
    res = w16.reg.submit_report(signed(gb16, vd16, bad16))
    ok(res.accepted and res.reason == "OUT_OF_SCOPE", "control: a prompt report is acted on")
    res = w16.reg.submit_report(signed(gb16, vd16, bad16))
    ok(res.accepted and res.reason == "duplicate",
       "the same message reported again is a duplicate, not a second violation")
    setup(lambda: w16.reg.acknowledge(agent_id=A, attestation=attest("alice", ack_action(
        A, w16.relayed[-1][1]["acknowledge_violation"]))), "setup: the owner acknowledges")
    w16.clock.advance(901)
    w16.reg.tick()
    ok(len(w16.reg._agents[A].seen) == 0,
       "a digest is dropped once its message can no longer be reported, with no report needed")
    for i in range(3):
        res = w16.reg.submit_report(signed(gb16, vd16, bad16))
        ok(not res.accepted and res.reason == "evidence_out_of_window",
           f"late report {i + 1} about a message older than the window: refused")
    bad16b = raw(w16, w16.reg.record_for(A), action="purchase", body="again")
    res = w16.reg.submit_report(signed(gb16, cb16.check(bad16b), bad16b))
    ok(res.accepted and res.reason == "OUT_OF_SCOPE",
       "late reports did not count against the reporter: a prompt one is still heard")
    ok(set(w16.reg._agents[A].seen) == {bad16b.content_digest()},
       "duplicate memory keeps only digests that can still be reported")
    w17 = world()
    register(w17, A, "key-a", "owner-a", scope())
    reporters = [(f"{REG}/agent:r{i}", f"key-r{i}", f"owner-r{i}") for i in range(6)]
    for rid, k, o in reporters:
        register(w17, rid, k, o, scope(counterparties=(A,)), principal="bob")
    def junk17(to):
        return Envelope(A, to, "chat", "", f"j-{to}", w17.clock(), w17.reg.record_for(A), "")


    for rid, k, _ in reporters[:5]:
        w17.reg.submit_report(lying_report(w17, junk17(rid), reporter=rid, key=k))
    ok(len(w17.reg._reports) == 5 and len(w17.reg._false) == 5,
       "setup: five reporters' counts are held while they are in the window")
    w17.clock.advance(601)
    rid, k, _ = reporters[5]
    w17.reg.submit_report(lying_report(w17, junk17(rid), reporter=rid, key=k))
    ok(len(w17.reg._reports) == 1 and len(w17.reg._false) == 1,
       "a reporter's counts are forgotten once nothing of them is left in the window")
    w18 = world()
    register(w18, A, "key-a", "owner-a", scope())
    register(w18, B, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
    others = [(f"{REG}/agent:r{i}", f"key-r{i}", f"owner-r{i}") for i in range(6)]
    for rid, k, o in others:
        register(w18, rid, k, o, scope(counterparties=(A,)), principal="bob")

    def junk18(to):
        return Envelope(A, to, "chat", "", f"j18-{to}-{w18.clock()}", w18.clock(),
                        w18.reg.record_for(A), "")


    for step in range(31):
        if step % 10 == 0:
            w18.reg.submit_report(lying_report(w18, junk18(B)))
        if step < 6:
            rid, k, _ = others[step]
            w18.reg.submit_report(lying_report(w18, junk18(rid), reporter=rid, key=k))
        w18.clock.advance(30)
    ok(len(w18.reg._reports) <= 2,
       f"a reporter who keeps reporting does not pin the others' counts in memory "
       f"({len(w18.reg._reports)} reporters held)")
except Exception as _e:
    ok(False, f"[evidence has a shelf life; duplicate memory is bounded] stopped early: {type(_e).__name__}: {_e}")

print("== the public log shows edits, removals and reordering ==")
try:
    log, head = w10.reg.transparency_log(), w10.reg.signed_log_head()
    ok(len(log) >= 4 and w10.reg.verify_log(log, head), "control: an untouched copy verifies")
    edited = w10.reg.transparency_log()
    edited[1]["scope_commitment"] = "0" * 64
    ok(not w10.reg.verify_log(edited, head), "an edited entry fails")
    dropped = w10.reg.transparency_log()
    del dropped[1]
    ok(not w10.reg.verify_log(dropped, head), "a removed middle entry fails")
    ok(not w10.reg.verify_log(w10.reg.transparency_log()[:-1], head), "a removed LAST entry fails")
    swapped = w10.reg.transparency_log()
    swapped[1], swapped[2] = swapped[2], swapped[1]
    ok(not w10.reg.verify_log(swapped, head), "reordered entries fail")
    # Length AND final hash edited to match, so only the signature can refuse it.
    truncated = w10.reg.transparency_log()[:-1]
    forged_head = {**head, "length": len(truncated), "hash": truncated[-1]["hash"]}
    ok(not w10.reg.verify_log(truncated, forged_head),
       "a head edited to match a truncated log fails its signature")
    ok(w10.reg.verify_log(w10.reg.transparency_log(), head),
       "control: editing earlier copies did not touch the registrar's own log")
    old_log, old_head = w10.reg.transparency_log(), w10.reg.signed_log_head()
    w10.reg.revoke(agent_id=A, attestation=attest("ops", revoke_action(A)))
    new_log, new_head = w10.reg.transparency_log(), w10.reg.signed_log_head()
    ok(w10.reg.verify_log(old_log, old_head),
       "setup: an older genuine head still verifies the older log on its own")
    ok(not w10.reg.verify_log(old_log, old_head, min_length=len(new_log)),
       "but not for a watcher that has already seen a longer head")
    ok(w10.reg.verify_log(new_log, new_head, min_length=len(new_log)),
       "control: the current head for the same watcher")
except Exception as _e:
    ok(False, f"[the public log shows edits, removals and reordering] stopped early: {type(_e).__name__}: {_e}")

print("== the public log publishes commitments, not scopes ==")
try:
    w15 = world()
    secret_scope = scope(actions=("chat", "medical:records"),
                         counterparties=(f"{REG}/agent:secret-partner",))
    rec15 = register(w15, A, "key-a", "owner-a", secret_scope)
    narrow15 = scope(actions=("chat",), counterparties=(f"{REG}/agent:secret-partner",),
                     version=2)
    narrow_sig15 = sign_scope("owner-a", A, "key-a", narrow15)
    w15.reg.request_scope_change(agent_id=A, new_scope=narrow15, new_scope_sig=narrow_sig15)
    wide15 = scope(actions=("chat", "medical:records", "billing:pay"),
                   counterparties=(f"{REG}/agent:secret-partner",), version=3)
    wide_sig15 = sign_scope("owner-a", A, "key-a", wide15)
    widen(w15, A, "key-a", "owner-a", wide15, ["alice", "bob"])
    w15.clock.advance(86_401)
    w15.reg.tick()
    log15 = w15.reg.transparency_log()
    text15 = json.dumps(log15)
    ok(all(x not in text15 for x in ("medical", "billing", "secret-partner", "chat")),
       "no action or counterparty appears in the public log")
    ok("alice" not in text15 and "bob" not in text15,
       "the humans who approved the widening are not named in it")
    by_event = {}
    for entry in log15:
        by_event.setdefault(entry.get("event"), entry)
    ok(by_event["register"]["scope_commitment"]
       == scope_commitment(A, secret_scope, rec15.scope_sig)
       and by_event["scope_narrowed"]["scope_commitment"]
       == scope_commitment(A, narrow15, narrow_sig15)
       and by_event["scope_widened"]["scope_commitment"]
       == scope_commitment(A, wide15, wide_sig15),
       "whoever holds the signed scope can check every entry against it")
    ok(by_event["widening_pending"]["approvals"] == 2,
       "the log still shows that two humans approved")
    ok(scope_commitment(A, secret_scope, "00" * 32) != by_event["register"]["scope_commitment"],
       "a guessed scope without its signature does not match")
    wg = world()
    PARTNER = f"{REG}/agent:partner"
    register(wg, A, "key-a", "owner-a", scope(counterparties=(PARTNER,)))
    register(wg, PARTNER, "key-b", "owner-b", scope(counterparties=(A,)), principal="bob")
    bad_g = raw(wg, wg.reg.record_for(A), action="purchase", to=PARTNER)
    rep_g = signed(gateway(wg, PARTNER, "key-b"), checker(wg, PARTNER).check(bad_g), bad_g)
    ok(wg.reg.submit_report(rep_g).accepted, "setup: the partner reports a violation")
    lie_g = lying_report(wg, raw(wg, wg.reg.record_for(A), to=PARTNER), reporter=PARTNER)
    wg.reg.submit_report(lie_g)
    report_entries = [e_ for e_ in wg.reg.transparency_log()
                      if e_.get("event") in ("violation", "report_not_reproduced", "sighting")]
    ok(len(report_entries) == 2 and all("partner" not in json.dumps(e_) for e_ in report_entries),
       "report entries never name the reporter")
    ok(report_entries[0]["report"] == report_commitment(rep_g)
       and report_entries[1]["report"] == report_commitment(lie_g),
       "the reporter can find its own report by its commitment")
except Exception as _e:
    ok(False, f"[the public log publishes commitments, not scopes] stopped early: {type(_e).__name__}: {_e}")

print("== non-finite times refuse; they never read as fresh, current or due ==")
try:
    NONFINITE = (float("nan"), float("inf"), float("-inf"))
    w13 = world()
    for bad_v in NONFINITE + (10 ** 400,):
        for label, build in [
            ("scope end", lambda b: scope(not_after=b)),
            ("scope window", lambda b: scope(window=b)),
            ("record not_after", lambda b: RegistryRecord(**record_fields(w13, not_after=b))),
            ("record issued_at", lambda b: RegistryRecord(**record_fields(w13, issued_at=b))),
            ("message sent_at", lambda b: Envelope(A, B, "chat", "x", "n", b,
                                                   signed_record(w13))),
            ("revocation issued_at", lambda b: RevocationList(REG, 1, b, frozenset(),
                                                              frozenset())),
            ("policy duration", lambda b: RegistrarPolicy(b, 1, 1, 1, 1, 1, 1, 1, 1)),
            ("evidence window", lambda b: RegistrarPolicy(1, 1, 1, 1, 1, 1, 1, 1, b)),
        ]:
            got = outcome_of(lambda b=bad_v, f=build: f(b), ValueError)
            ok(got.startswith("refused:"),
               f"{label}={bad_v if bad_v != 10 ** 400 else '10**400'} refused at construction "
               f"({got})")
    register(w13, A, "key-a", "owner-a", scope())
    real_rec = w13.reg.record_for(A)
    for bad_v in NONFINITE:
        c13 = checker(w13, B)
        c13._clock = lambda b=bad_v: b
        vd = c13.check(raw(w13, real_rec))
        ok(vd.outcome is Outcome.INVALID and vd.reason == "clock_unreadable",
           f"checker clock {bad_v}: refused as unreadable")
        g13 = gateway(w13, A, "key-a")
        g13._clock = lambda b=bad_v: b
        refused(lambda g=g13: g.seal(recipient_id=B, action="chat", body="x"), GatewayRefused,
                "clock_unreadable", f"gateway clock {bad_v}: refused as unreadable")
    ok(checker(w13, B).check(raw(w13, real_rec)).outcome is Outcome.ACCEPTED,
       "control: a finite clock accepts the same message")
except Exception as _e:
    ok(False, f"[non-finite times refuse; they never read as fresh, current or due] stopped early: {type(_e).__name__}: {_e}")

if failed:
    sys.exit(f"\n{len(failed)} CHECK(S) FAILED")
print(f"\nALL {p} CHECKS PASSED")
