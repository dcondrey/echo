# Security model

The attester can generate arbitrary documents, events, timing values and
proof attempts, and can control its application and exported files. A signing
key authenticates its holder's assertion; it does not make that assertion true.
Independent verification must reject false statements about the specified
computation under an explicit, composed security bound.

## General primitive obligation

A general execution profile must specify its public program/transition identity,
parameters, input and output bindings, context and declared properties. Its
witness contains the state transitions, memory accesses and necessary proof
auxiliaries. Acceptance must enforce initialization, every required transition,
authenticated memory consistency, boundaries and final outputs against that
same statement. Every deferred evaluation must reach a binding commitment or
public value. This describes an obligation, not an already constructed primitive.

Any resource-hardness, sustained-memory, sequentiality, elapsed-time or physical
provenance claim needs its own argument beyond proof of the execution relation.
Unchanged M1, the field prototype and editing-history profiles retain separate
relations, assumptions and evidence.

## Editing-history application target

The candidate relation starts from a declared initial document D0 and applies
an ordered sequence of bounded, canonical replacement events:

~~~text
D_(i+1) = Apply(D_i, event_i)
h_(i+1) = H_history(h_i, Encode(profile, session, context, i, event_i))
public = (profile, session, context, event_count, H_document(D_final), h_final)
~~~

This is an obligation to specify, not an implemented protocol. The profile
must fix text/offset semantics, encodings, hashes, limits, initialization,
history binding and final acceptance. Imported initial content must be declared.
Every retained feature must be bound to the same events/document states;
proofs about an unrelated document do not qualify.

Hash chains and document-state commitments can bind the exact changes directly.
Adding linguistic features is not required to prevent an unrelated final text
from being substituted for the committed text. A semantic embedding is a
computed feature, not a cryptographic hash or an observation of human intent.

## Concrete adversarial history

An attacker chooses an AI-written essay, constructs a sequence of valid edits
including deletions, paragraph moves and revisions, assigns plausible pauses
near clauses, computes every required feature, and proves that sequence. The
event relation can be entirely correct. A large insertion also extends a valid
hash chain when included and hashed correctly; it does not cryptographically
break the chain.

Metrics may be tested as statistical signals. They do not prove that pauses
were caused by thinking, that text was invented rather than transcribed, or
that a human generated the observed inputs. Human and automated processes
can produce the same verifier-visible evidence. Any stronger claim needs
additional explicit observations/trust assumptions and adversarial evidence;
an unfakeable Human Effort Matrix is not established.

## Privacy and verification boundaries

Succinctness does not imply zero knowledge. Hiding words requires a suitable
proof property and a disclosure analysis; timing, features and commitments can
still leak information. Raw keystrokes, text, biometrics and keys are private
local data unless the user explicitly exports them.

A verifier must bind the exact presented text, supported profile, context and
complete proof; bound parsing/allocation/work; reject unknown algorithms,
malformed encodings and incomplete proofs; and discharge every deferred claim.
No fallback may upgrade a hash-only, signed-only or sampled certificate into
an ECHO SNARG result. Freshness, single-use redemption, physical time and
capture-origin authentication each need separate claims and mechanisms.
