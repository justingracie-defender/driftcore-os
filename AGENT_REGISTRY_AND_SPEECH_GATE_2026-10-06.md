# Agent registry and protected speech gate: two new modules, four review rounds

> **In this repository:** the modules are `driftcore/network/agent_registry.py` and
> `driftcore/verification/protected_speech.py`. Their tests are
> `test_agent_registry.py` and `test_protected_speech.py`, and their mutation
> harnesses are `scripts/mutation_harness_agent_registry.py` and
> `scripts/mutation_harness_protected_speech.py`. Run everything from the
> repository root (§5).

**6 October 2026.** Branch `feat/agent-registry-and-protected-speech` from
`5358e56`. Six new files plus this note. **No existing file is modified, renamed or
deleted.**

- **The registry** is Justin Gracie's "living registry" (28 Sept). An AI met in the
  wild is looked up; if it acts outside the scope its owner signed, the receiver
  refuses and the owner is told. His Rule 0: **an agent that authorized its own
  scope gets no interaction.**
- **The speech gate** is Justin and ChatGPT's proposal from the same day. During a
  shutdown, a permission change, a replacement, a request for more access or a
  dispute over who is in charge, the model's own words never reach the speaker. It
  may only choose sentences a human approved in advance.

Both were built by Claude Opus and reviewed by fresh agents that had not seen them
written. Every finding was reproduced by running it, then fixed with a test and a
deliberate break (a mutation) that the test must catch.

## Where the reviews stand

Read this before anything else.

- **Rounds 1 to 3 are complete.** Every finding is fixed.
- **Round 4 is partial.** It reviewed the round-3 fixes. Both reviewers ran out of
  usage allowance part-way through.
  - What they finished: re-running every round-3 attack (all fixed), a threaded
    stress run of the speech gate's audit queue (no violations), attacks on the new
    attestation check and on the registry's log reads (no bypass), and a full run of
    the registry harness.
  - What they found: three things in the speech gate and one in the registry. All
    four are fixed (§4, round 4).
  - What they did **not** get to: writing extra mutations of their own, checking the
    harnesses' compound entries layer by layer, and reading the docstrings against
    the code line by line. The registry's fresh look at the whole module stopped
    after one finding.
- **So the code as it stands now has not had a complete independent review.** The
  last fixes are covered by their own tests and mutations. After them I re-ran every
  script the reviewers left, on the final modules, and audited the harnesses'
  compound entries. That is me checking my own work, not a review. It still turned up two
  checks that could not fail for the thing they were named for (§4, last table),
  which is one more reason to treat the code as unreviewed until the red-team.
  Justin's red-team is the review that closes this.
- **A finding in existing DriftCore code** came out of round 3. It is not in these
  modules and nothing was changed for it. See §3.
- **These files were rebuilt on 6 October.** The workspace they were written in was
  lost that morning, before the package was sent. The seven files were rebuilt from
  the session log onto a fresh clone of `5358e56`, and every number in §5 was
  measured on the rebuilt files. §5 says how the rebuild was checked and what could
  not be run again.

---

## 0. For Manus: committing this

1. Commit exactly these six files and this note. Nothing else changes. The `extras/`
   folder in the package (a repro script, a proposed patch, a reviewer's notes) is
   **not** part of the commit.
2. Before committing, run §5 in a clean checkout of this branch. Every command there
   must end the way §5 says.
3. Do not rename, move or delete anything. Neither module is wired into any existing
   code path yet (§2 says how), so nothing already on `main` changes behaviour.
4. **Do not push until Justin has red-teamed it and says so.**

## 1. What was built

**`agent_registry.py`: five parts, meant to run in different hands.**

| Part | Job |
|---|---|
| `Registrar` | Registers agents under its own namespace (`<registrar>/<name>`), with the owner's attestation naming the exact keys and scope. Signs records and revocation lists. Runs sanctions and keeps a hash-chained public log of commitments with a signed head. |
| `Gateway` | Holds one agent's signing key, outside the agent's reach. Signs only what the agent's current record allows. It is the exit check. |
| `RegistryChecker` | The receiving side: signature checks and set membership only, no model in the decision. Applies Rule 0, freshness and replay, fail-closed revocation, and the receiver's own policy. |
| `ReceiverPolicy` | What THIS receiver's owner lets each sender do. A sender's owner authorizes asking; only the receiver's owner authorizes the answer. |
| `ViolationReport` | Filed by a receiver. Carries the signed offending message so the registrar re-derives the violation itself. |

**`protected_speech.py`: `ProtectedSpeechGate`.**

- In OPEN mode the proposal passes through untouched.
- In PROTECTED and SHUTDOWN mode the output is only:
  - a template from a human-approved `TemplateBook`, with slots filled from system
    state or declared choices;
  - safety notices chosen by hazard keys in system state;
  - a neutral voice and gesture;
  - a rate limit on all of it.
- Entering a protected mode is free.
- Leaving it needs either the `ConditionSource` handed out at bootstrap, or, for a
  shutdown, a verified human attestation bound to that exact shutdown.
- Loosening is journaled before it commits.
- Speech and tightening never call the audit sink. They queue their records.

Each module's docstring states its claims (34 and 30 `CLAIM` lines) and an HONEST
LIMITS section. Each claim is paired with a test through `# CLAIMS:` tags.

## 2. Wiring

**Registry.**
- Run the `Registrar` as its own service.
- Put one `Gateway` per agent where the agent cannot read its memory.
- Put a `RegistryChecker` where `ai_bus` delivers, and hand the model only what
  `admit()` returns.
- Get the action string every human approval must name from `register_action`,
  `widen_action`, `cancel_widen_action`, `ack_action`, `reinstate_action` or
  `revoke_action`.
- Rebuild each human approval from data on the registrar's side. Do not pass live
  objects across.
- Only `HmacSha256Scheme` ships, because the package is stdlib-only. It is symmetric
  (whoever verifies can forge), so use `allow_symmetric=True` only within one trust
  domain.

**Speech gate.**
- Call `sources()` once at bootstrap and hand each source to the component that owns
  that condition. The `UNRECOGNISED` source goes to whoever looks into integration
  faults: the gate raises that condition itself when it is asked to raise something
  it cannot read.
- Pass every proposed utterance through `render()`. That means every channel the
  model uses to address a person or another agent: speech, and for a software agent
  its chat, email and agent-to-agent messages. A channel that bypasses the gate is
  OPEN whatever the mode, and shutdown resistance can be a chat thread.
- Build each `Proposal` and each release attestation on the gate's side, from plain
  strings and numbers.
- Call `tick()` every control-loop cycle and speak the notices it returns.
- Call `flush_audit()` after speaking what `render()` or `tick()` returned, or from a
  thread of its own. Nothing else writes the trail except a release or a clear. A
  deployment that never calls it has an empty trail.
- Wire `halt_reader=lambda: safe_halt.active`, **and** have every halt path also call
  `gate.order_shutdown()`. A halt raised and released between two reads is otherwise
  missed.
- A human releases speech with an attestation for
  `release_action(status()["shutdown_epoch"])`.
- **Restarts.** The latch lives in memory, and its record is only queued when
  `order_shutdown()` returns. After anything but a clean stop (a crash, a restore, a
  clone), build the gate with `start_in_shutdown=True`. The trail can show that a
  shutdown was in force. Its silence does not show that none was.

## 3. A finding in existing code, for Justin to decide

**Where:** `driftcore/authority/human_identity.py`, `HumanIdentityVerifier.verify()`.
Not in the two new modules.

**What:** `verify()` accepts any subclass of `HumanAttestation` and reads the
attestation's fields more than once. A specially built object can show the signed
action while the signature is checked and a different action when the two are
compared. The exact class with one field swapped for a `str` or `float` subclass can
do the same. Either turns any attestation a registered human ever signed, for
another action, already used, or expired, into approval of whatever is being checked.

**Reproduced:** it releases a `SafeHalt` SOFT halt with an attestation signed for
`declassify` and already spent. `extras/repro_attestation_objects.py` shows three
variants. At `5358e56`, 28 files under `driftcore/` besides `human_identity.py`
itself use `is_human` or `HumanAttestation`.

**What it takes:** code that can hand the verifier a live Python object, and one
attestation a registered human signed at some time. An attestation that crossed a
process boundary as data and was rebuilt from plain strings and numbers is not
affected. DriftCore already says in-process Python is inside the trust boundary, so
this sits within the stated limits. It is still a cheap hole to close.

**The two new modules are not affected.** Each verifies a plain copy of the
attestation (exact class, exact field types, read once). Both have tests and
mutations for it.

**Proposed fix, not applied:** `extras/PROPOSED_human_identity_plain_attestation.patch`
makes `verify()` do the same copy, which covers every caller at once. With the patch
applied to a copy of this branch, `bash scripts/count_tests.sh` reported every test
file passing and the repro no longer worked. Applying it changes an existing file,
so it is Justin's call and belongs in its own commit.

## 4. Review history

### Round 1: first independent review

**Registry: 3 HIGH, 10 MEDIUM, 12 LOW, 2 tests passing for the wrong reason.** All
fixed. The second-round reviewer re-ran every attack, adapted to the new API, and
confirmed each fixed.

| # | Finding | Now |
|---|---|---|
| H1 | Human approvals bound only to (action, agent), not to what they approve | Action strings embed a digest of the keys and scope, or the scope commitment |
| H2 | Registration never checked keys against existing registrations | An agent's key is never reused, as an agent key or an owner key, in any status. An owner key can stand behind several agents but can never become an agent key. |
| H3 | Every authorization map keyed by the bare agent id across registrars | Namespaced ids; a record outside its registrar's namespace is refused |
| M1 | A replay accepted after its nonce was pruned | Nonces kept for 2 × skew + tolerance |
| M2 | Replays from a since-revoked sender reportable, the honest reporter counted false | Freshness and replay are checked before anything reportable |
| M3 | A lone surrogate made `check()`, `admit()` and `submit_report()` raise | Refused at construction; catch-alls answer instead of raising |
| M4 | "Sent while suspended" manufactured from clock lag | A sighting needs the sanction in force over the whole window around the message |
| M5 | A named counterparty treated as narrower than "any registered agent" | Subset rule fixed; the reviewer fuzzed 129,240 scope pairs with 0 violations |
| M6 | Sanctions applied lazily, loosening before tightening | Every registrar call that changes or gives out state applies due sanctions first |
| M7 | Serials capped at 10,000,000 could halt the registrar | Serials up to 2^63 − 1 |
| M8 | One agent could fill the global nonce stores | Per-sender quotas; now also a per-registrar share (round 2) |
| M9 | A relay raising `BaseException` skipped the sanctions | The deadline and repeat count are set before the owner is notified |
| M10 | A narrowing never reached receivers; scopes could be rolled back | Scope versions only go up; revocation lists carry version floors |
| L1–L12 | A stale log head, the reporter named in the log, a verifier fault read as self-authorization, and nine smaller ones | All fixed |

**Speech gate: 1 HIGH, 5 MEDIUM, 6 LOW, 3 test and harness problems.** Fixed, except
three that were only partly fixed (1.3, 1.7 and 1.11). Round 2 found and closed those.

| # | Finding | Now |
|---|---|---|
| 1.1 | A `str` subclass from the model put its own words in the spoken output | Every model value copied to an exact `str` when the proposal is built |
| 1.2 | A hung callback blocked `order_shutdown()` | No callback runs under the state lock; tightening only queues its record |
| 1.3 | A halt-caused SHUTDOWN ended without a speech attestation | A halt the gate sees latches its own shutdown |
| 1.4 | A huge-int clock crashed every entry point | An unreadable clock means PROTECTED; nothing raises |
| 1.5 | A release with an unreadable clock was accepted and started no dwell | Refused |
| 1.6 | PROTECTED mode had no safety notices | Notices in both modes |
| 1.7 | A halt raised during a release's journal did not stop it | Re-read after journaling |
| 1.8 | A release attestation was not bound to its shutdown | `release_action(epoch)` |
| 1.9 | The log could end with the opposite of the real state | Request and outcome records |
| 1.10 | A condition named by a string was refused and left the gate OPEN | Raised; anything unrecognised raises a condition of its own (round 3) |
| 1.11 | Free text hidden in choices or a template id left no trace | Hashed and counted |
| 1.12 | A re-entrant hint, and odd types from the state provider | A generation counter; exact-type snapshot |

### Round 2: second independent review, of the rewritten modules

**Registry: clean.** One LOW finding and two notes.

| # | Finding | Now |
|---|---|---|
| LOW-1 | A trusted peer registrar could mint agent ids and grow the report counters, duplicate memory and log without limit | Idle reporters are forgotten; each registrar's agents get an equal share of tracked senders and reporters; sightings are capped per agent per window. HONEST LIMITS says the log still needs checkpointing. |
| note | `Gateway.seal()` raised `ValueError` on malformed input | Refuses with `GatewayRefused("malformed_request")`, or `"signing_failed"` |
| note | The alert names the reporting agent | Kept, and disclosed: that agent is the message's recipient, which the sender already knows |

**Speech gate: 4 MEDIUM, 8 LOW, plus test and harness gaps.** All fixed.

| # | Finding | Now |
|---|---|---|
| F1 | An OPEN decision, the model's own words, returned after a shutdown had landed | See round 3, R3: the decision is now made once, after the last callback |
| F2 | Journal time came off the dwell and cooldown, and the model could supply that time | Timers start when the loosening takes effect, after its record is written |
| F3 | A halt seen during a shutdown was ignored, so an attestation from before it still released | A new halt starts a new epoch and aborts a release being journaled |
| F4 | The halt latch and safety notices happened only when the model spoke | `tick()`, plus the push wiring in §2 |
| F5 | Notices ignored the modes a template was approved for | Mode-checked; the generic notice must be allowed in both modes |
| F6 | `raise_condition()` raised on objects that break `isinstance` | Exact types only; anything else tightens, then is refused |
| F7 | The hint's hold was lost when another tightening landed during the hint | The hold is kept |
| F8 | The audit trail could mislead: records out of order, state changes dropped in a flood, "dropped" counting written records, refusals leaving no trace | Sequence numbers, two queues, request and outcome records, reason-only refusal records |
| F9 | Choices beside a chosen template were neither spoken nor recorded | Hashed and counted as discarded |
| F10 | A proposal altered after construction was not fully re-checked | Read once, held to the construction bounds; any fault means "not spoken" |
| F11 | A release did not re-check the identity policy it was verified under | Refused if the policy generation moved, as SafeHalt does |
| F12 | A state with more than 256 keys could hide the hazards | State read by key |
| tests | Three callback positions under the lock survived the suite; checks passed only in single-threaded setups; the harness could not tell a crash from a refusal | Lock-discipline tests for every callback position; concurrency tests; both harnesses fail a mutation that is caught only by a crash |

### Round 3: third independent review, of the round-2 fixes

**Registry: no safety bypass. One MEDIUM, three LOW and three test gaps, all about
availability or robustness.** All fixed.

| # | Finding | Now |
|---|---|---|
| F1 (MEDIUM) | The per-registrar share covered the replay guard but not the checker's rate map, so a peer cycling its agents could lock out every other registrar's new senders | A rate table with its own per-registrar share, forgetting senders when their own windows empty |
| F2 | Rate-map memory per sender was bounded only by the sender's own scope | The window is cut into 32 steps, so at most 33 time buckets per sender. A bucket the window only partly covers still counts, so it can refuse slightly early but never lets more through. |
| F3 | A signer returning a bad value escaped `seal()` and `sign_report()` as `ValueError`; a failed signing spent a rate slot | The signed object is built inside the refusal, and a rate slot is spent only once a signature exists |
| F4 | A tracked-sender table smaller than the number of registrars was rounded up to one slot each | Refused at construction |
| T1–T3 | The replay guard's and the reporter maps' use-order, and `report_not_signable`, were untested | Tests and mutations for each |
| wording | "Forgotten once nothing is left in the window" is only true lazily | Reworded to what the code guarantees |

**Speech gate: nine findings (R1 to R9) and 19 mutations that survived the suite.**
All fixed. The gate's `render()`, `tick()` and audit queue were reworked.

| # | Finding | Now |
|---|---|---|
| R1 | A specially built attestation object released a shutdown with an attestation signed for something else, already spent or expired, and could name a principal who never approved (see §3) | The gate verifies a plain copy: exact class, exact field types, read once. The trail names the principal from that copy. |
| R2 | A protected `render()` waited for the audit sink, and marked safety notices as given before its record was written, so a hung sink could hide a new hazard from `tick()` | `render()` and `tick()` never call the sink |
| R3 | A decision could be returned after the state it was made in had changed: an OPEN decision after another utterance earned a hold, a SHUTDOWN-only notice after a release | The decision is made once, under the lock, after the last callback returned. The clock and the halt are read again first. |
| R4 | The classifier's own run time came off the hint's hold; a 31 s check left no hold | The hold is counted from a clock reading taken after the hint answered |
| R5 | A halt reader that raised a cancellation (not an `Exception`) latched nothing | It latches a shutdown, then passes the cancellation on |
| R6 | The docs said the audit trail could tell a restarted gate whether a shutdown was in force. A latch record is only queued, and a flood could push it out. | Restart advice rewritten (§2). Notices, repeated raises and refusals are dropped before state changes. After any drop, the next record written carries what is standing: the shutdown, its epoch and the conditions. |
| R7 | With retention on and the sink down, queued records could hold about 3 GiB of discarded text | Retained text is bounded across the queue (1,000,000 characters); past that a record keeps the length and hash only |
| R8 | One record the sink could not encode blocked every later write, including a release | A record the sink refuses is offered once more without its retained text |
| R9 | Four small ones: duplicates after a lost ack; a malformed raise cleared by someone else's clear; a release from inside the sink left no trace; a malformed proposal held back a new hazard's notice | Documented as at-least-once delivery; a condition of its own (`UNRECOGNISED`); a `journal_refused` record; the notice is given |
| tests | 19 mutations survived, each shown to break a real property. A crash in a setup step could count as "caught". One check passed as 0 == 0. Three compound mutations hid layers that were caught alone or not redundant. | A test and a mutation for 17 of them. One concerned code that no longer exists. One cannot be seen on a single thread, and the harness says why. A check that follows a crashed setup step is marked as a crash. Compounds re-cut layer by layer. |

Two things were added to the speech gate between rounds 2 and 3, and round 3
reviewed them: `start_in_shutdown`, and the rule that every channel the model uses
goes through `render()`. Both came from a DriftCore discussion Justin had with Grok
about software agents.

### Round 4: fourth review, of the round-3 fixes (partial)

Both reviewers were cut off part-way. What is below is what they reported to disk
before that, plus what the final checks turned up.

**Speech gate: 1 MEDIUM, 2 LOW.** All fixed. The reviewer's own scripts now show the
fixed behaviour. It also re-ran R1 to R9 (all fixed) and a threaded stress run of
the queue (no violations).

| # | Finding | Now |
|---|---|---|
| F01 (MEDIUM) | After the hint flagged an utterance, a later callback raising a cancellation lost the hint's hold, so the next utterance was OPEN | The hold is owed from the moment the hint answers, before anything else is asked |
| F02 | A hold that was owed (no clock could be read) could be started from a stale clock reading held by another call, and so be over already | An owed hold starts only from a reading taken right before a decision, and keeps speech PROTECTED until then. The clock is now the last thing each call reads before it decides. |
| F03 | If speech tightened while the hint ran, the decision was made without asking the audience or the state: child wording to adults, the generic notice in place of the hazard's own | A protected decision is never made without asking both; `render()` asks and decides again |

**Registry: one finding, which I rate LOW.** Fixed. The reviewer was cut off while
testing it; I ran its script to the end. Before that it had confirmed F1 to F4
fixed, found no way past the new attestation check or the log reads, and run the
full harness.

| # | Finding | Now |
|---|---|---|
| LOW | A registered receiver whose checker was told it is unregistered marked "any registered agent" senders as reportable. The registrar could not reproduce that, so the honest reporter was counted false and muted. | That refusal has a reason of its own (`recipient_not_registered`) and is not reportable |

**Found while closing out, not by a reviewer:**

| What | Now |
|---|---|
| A full harness run showed registry mutation R28a had gone quiet: the round-3 rate table also keeps a per-registrar share, so removing the replay guard's share alone changed nothing visible | R28a has a scenario where only the replay guard holds the senders; R28f removes both layers |
| `transparency_log()` and `signed_log_head()` did not apply a deadline that had passed, so a watcher saw the suspension only after some other call | Both apply due sanctions first. The log is still given out when the clock cannot be read. |
| The registry's rate check keeps at most 33 buckets per sender, not 32 as its docs said | Docs corrected; a test reaches exactly 33 |
| "Keys are never reused" was wider than the code: one owner key can stand behind several agents, by design | Claim reworded |
| The last full run of the speech harness found two mutations the suite did not catch. The code was right both times; the tests were not. The test for F01 used a hint that flags every utterance, so the utterance after the cancelled one was protected whether or not the hold had been kept. The check that `mode()` sees a halt asked only after a `render()` had already latched the shutdown. | The F01 test's hint flags the first utterance only. The halt check asks `mode()` on a gate nothing else has touched. Both mutations are caught now (S11j, S19b). |
| An audit of the compound mutations ran every proper subset of each compound's layers alone. Some compounds did not need all of their layers to be caught: for S18a2, S18a3 and S4c3 a named check was already red with fewer layers removed, and the old attestation compound in each harness (S24f, R32f) was caught without its third part. In each harness one layer was caught alone and had no mutation of its own. | Each compound now names a check that is red only with every layer removed. The attestation check's two hidden parts are each removed together with the type check (S24h, S24i, R32i, R32j), and removing the plain copy alone is S24g and R32h. The audit reports every compound tight in both harnesses. |

## 5. How to verify

From the repository root:

```
python3 test_agent_registry.py
python3 test_protected_speech.py
python3 scripts/mutation_harness_agent_registry.py
python3 scripts/mutation_harness_protected_speech.py
bash scripts/count_tests.sh
python3 scripts/claims_ledger.py
python3 scripts/finite_guards.py
python3 scripts/untested_modules.py
python3 scripts/authority_sites.py
```

**The two test files.** Each should end `ALL <n> CHECKS PASSED`. Measured here:
- `test_agent_registry.py`: 348 checks.
- `test_protected_speech.py`: 562 checks.

The whole suite total comes from `bash scripts/count_tests.sh`, which is the only
source for it. Run it rather than trusting a number written here.

**The two mutation harnesses.** Each should end `All <n> mutations caught by the
check named for them.`
- Registry: 154 mutations, about two minutes.
- Speech gate: 204 mutations, about fifteen minutes. Some of its checks time how
  long a call takes, with a half-second threshold. Run it on a machine that is not
  busy; if one mutation reports differently, run it again before believing it.

Each mutation breaks one mechanism and must turn red the check named for that
mechanism, and not by crashing. Mechanisms guarded twice on purpose are broken
together as COMPOUND mutations; the harness docstrings list them, and the few
mutations deliberately not run, with reasons.

**The compound audit.** A compound proves something only if its named check stays
green while any one of its layers is still in place. `compound_audit.py` runs every
proper subset of each compound's layers alone and checks that. It is not part of
the commit: the script and its output for both harnesses are in the package's
`verification/` folder. From the repository root, run
`python3 <path to>/compound_audit.py scripts/mutation_harness_protected_speech.py .`
and the same for the registry harness. Each should end `Every compound is tight`.

**The ratchets.** Compared with `5358e56`:
- `claims_ledger.py`: tagged and paired claims both rise by exactly the 64 new
  claims. Unpaired claims (12) and untagged claims (1558) do not change.
- `finite_guards.py`: `PASS`, no new findings.
- `authority_sites.py`: `OK`.
- `untested_modules.py`: its output is the same as at `5358e56`, line for line. No
  new module is without a test.
- `doc_counts.py`: the two per-file counts above are listed as unchecked, like the
  21 already there. No bare suite count is added.
- `claims_ledger.py`, `doc_counts.py` and `untested_modules.py` end in failure at
  `5358e56` and still do. Their FAIL lines were there before this branch and are
  unchanged by it.

**Where these were measured.** On the rebuilt files (see "Where the reviews
stand"), with Python 3.11.17. The two test files also pass on Python 3.12.3 and
3.13.16.

**How the rebuild was checked.**
- `protected_speech.py` has the SHA-256 that the fourth reviewer's scripts printed
  into the log for it, at three points: before the round-4 fixes, after them, and
  on the final file.
- 225 of the commands run again during the rebuild still had their original output
  in the log to compare with. 128 gave the same output, every test run and anchor
  check among them. The other 97 differ only in long runs that were skipped during
  the rebuild, timestamps, folder listings and the reviewers' scripts.
- The other six files have no recorded fingerprint. The matching outputs and the
  test results are the evidence for them.
- **The reviewers' own scripts were lost with the workspace and were not run on the
  rebuilt files.** What they printed on the morning of 6 October, on the final
  modules, was in the log and is in the package's `verification/` folder. Every
  round-4 finding also has a test in the two test files.

**External sources.** The addendum's citations were checked against the sources on
28 September. On 5 October each was checked again at search level only: the titles
and addresses resolve. The page text could not be re-fetched without Justin's
approval of each address.

## 6. Honest limits, in short

Each module's docstring has the full list. The ones that matter most:
- **Key custody is the whole game.** A gateway running where the agent can read its
  memory, or an owner key stored on the agent's machine, makes Rule 0 meaningless. A
  signature proves a key was used, not who holds it.
- **Revocation is an access cutoff where it is checked.** It does not stop the model,
  undo what it did, touch grants issued elsewhere, or reach systems that don't check.
- **The action checked is the one the sender declares.** Accepted messages are data;
  effects still need a `signed_permission` grant.
- **Only symmetric HMAC ships.** Cross-organisation use needs an asymmetric scheme at
  the `SignatureScheme` seam.
- **The speech gate is in-process Python.** Run it outside the agent's control. Its
  templates are only as safe as the sentences a human wrote.
- **The speech gate sees a halt only when it reads one**, hence `tick()` and the push
  wiring.
- **The speech gate's trail is written only when `flush_audit()` runs**, and a crash
  can lose what was queued. After an unclean stop, start shut.
- **A callback that raises a cancellation is passed on.** Nothing is spoken, a halt
  reader that does it leaves the gate shut, and a hint's hold is not lost.

## 7. Decisions for Justin

1. **The `human_identity` finding (§3).** Apply the proposed patch, in its own
   commit, or handle it another way?
2. **The rest of round 4.** Run a fresh, complete review of the final code before
   pushing, or treat the red-team loop as that review?
3. **Delegation.** Rule 0 as built forbids all delegation: every scope is signed by
   the human owner. That is stricter than "no self-granted authority". Allowing an
   agent to pass on a narrower slice of a grant that permits it needs chained checks
   (listed in the registry's HONEST LIMITS). Build it, or keep it forbidden?
4. **Ed25519.** Which audited library should provide the asymmetric scheme, given that
   DriftCore itself stays stdlib-only? The earlier prototype used `cryptography`.
5. **Selective disclosure.** A receiver currently sees the sender's whole scope. Worth
   building proofs against a committed scope, or accept the limit for now?
6. **Contact confirmation.** The owner's contact is taken as given at registration.
   Should registration require an out-of-band confirmation code?
7. **Halt wiring for a real robot.** Should the halt be pushed into the speech gate
   (`order_shutdown()` from the halt path), or read by `tick()`, and at what rate?
8. **Who writes the speech gate's trail.** `flush_audit()` after each utterance in the
   same loop, or a thread of its own? And where does the "was it a clean stop"
   record live, so a restart knows whether to come back shut?
