# Research & Investigation Log — Nada Taleeb (1231555)

**Assigned track:** Credentials, Authentication, and Anti-Replay

**Owner:** Nada.
---
## Topic 1 — Password Protection / Key-Derivation Function (KDF)

**What to investigate:** how a password should be turned into
something the server can check without being able to recover
passwords in bulk if its database is stolen.

**Alternatives to compare (at minimum):**

- PBKDF2
- bcrypt
- scrypt
- Argon2
- A custom construction built on a hash function the team implements
  itself

**Questions we need to answer for each alternative:**

- Is it memory-hard, or only iteration-based? Why does that matter
  against an attacker with GPUs?
- How difficult is it to implement correctly, given our project's
  70%-from-scratch rule and timeline?
- What work factor / parameters would this option need, and how would
  we actually measure a good value on our own machine rather than
  guessing one?
- How is the per-user salt generated, sized, and stored? Why does it
  not need to be secret?
- Could the output of this KDF be reused for a second purpose, such as
  protecting a private key? What would that require, and what would
  need to happen if a user changes her password?
---

## Findings

### Why a Plain Hash Is Not Enough

Hashing a password directly, even with a strong hash such as SHA-256,
is fast, which is exactly the problem for password protection. If the
credential database is stolen, an attacker can test a very large number
of candidate passwords using GPUs or specialized hardware.

A password-based KDF deliberately makes each password guess more
expensive, so an offline guessing attack requires substantially more
work per candidate password. The alternatives below are designed to
address this problem in different ways. Their main differences are how
they make password guessing expensive, how resistant they are to
specialized attacker hardware, and how difficult they would be for us
to implement and test correctly.

---

### PBKDF2 (Password-Based Key Derivation Function 2)

- **How it works:** PBKDF2 applies a pseudorandom function, commonly
  HMAC over a hash function such as SHA-256, to the password and salt
  repeatedly for a configurable number of iterations. The final result
  is a derived key.

- **Important parameters:** the iteration count, which acts as the main
  work factor; a per-user salt; the underlying pseudorandom function;
  and the desired output length.

- **Memory usage:** PBKDF2 uses a small and essentially fixed amount of
  memory regardless of how high we make the iteration count. Therefore,
  it is iteration-based rather than memory-hard.

- **Why memory matters:** because PBKDF2 mainly increases computational
  work without requiring a large amount of memory, attackers can
  parallelize many password guesses using GPUs or specialized hardware.
  Increasing the iteration count makes each guess more expensive, but
  it does not provide the same memory-hardness property offered by
  scrypt or Argon2.

- **Standardization:** PBKDF2 is defined in RFC 8018 [1]. Password-based
  key derivation is also addressed by NIST SP 800-132 [2].

- **Implementation difficulty:** relatively low. PBKDF2 can be built
  using an HMAC/hash implementation and repeated operations, making it
  closely related to material we already study in Hash Functions and
  authenticated constructions.

- **Project fit:** PBKDF2 would be comparatively easy for us to
  implement, understand, test, and explain. Its main disadvantage for
  our threat model is that it is not memory-hard.

---

### bcrypt

- **How it works:** bcrypt is built around a modified Blowfish
  key-setup procedure called `EksBlowfishSetup`. This procedure is
  deliberately made computationally expensive. A configurable cost
  factor controls the amount of work required.

- **Important parameters:** the cost factor and a unique per-password
  salt. bcrypt traditionally uses a 128-bit salt. The cost is
  exponential, so increasing the cost value by one approximately
  doubles the amount of key-setup work.

- **Password-length consideration:** bcrypt implementations commonly
  have a 72-byte password input limit. Therefore, password-length
  handling would need to be considered carefully if we selected this
  option.

- **Memory usage:** bcrypt uses a relatively small and fixed amount of
  memory. Therefore, it is not considered memory-hard by modern
  password-hashing standards.

- **GPU resistance:** bcrypt was designed to make password guessing
  expensive and has characteristics that make it less attractive to
  attackers than using a fast general-purpose hash directly. However,
  it does not provide the configurable memory hardness available in
  scrypt and Argon2.

- **Standardization:** bcrypt was introduced by Niels Provos and David
  Mazières in *A Future-Adaptable Password Scheme* [3] and has since
  become widely deployed.

- **Implementation difficulty:** moderate to high for our project.
  Implementing bcrypt correctly would require us to implement the
  relevant Blowfish-based key-scheduling machinery, which is not
  otherwise required by our current SecureVault design.

- **Project fit:** bcrypt is a mature password-hashing approach, but it
  would require additional implementation work around Blowfish while
  still not providing modern configurable memory hardness.

---

### scrypt

- **How it works:** scrypt is a password-based KDF designed to require
  both computational work and a significant amount of memory. It
  creates and processes a large memory structure and performs
  memory-dependent operations during derivation.

- **Important parameters:** scrypt has three important cost parameters:
  `N`, `r`, and `p`, in addition to the salt and desired output length.
  `N` primarily controls CPU and memory cost, `r` affects the block
  size and memory requirement, and `p` controls parallelization.

- **Memory usage:** configurable and intentionally significant. This is
  one of scrypt's main security properties.

- **Why memory matters:** an attacker attempting many password guesses
  in parallel needs memory resources for each computation. This makes
  large-scale parallel attacks more expensive than an algorithm that
  primarily requires CPU operations.

- **Standardization:** scrypt was introduced by Colin Percival in
  *Stronger Key Derivation via Sequential Memory-Hard Functions* and
  is specified in RFC 7914 [4].

- **Implementation difficulty:** high. A correct implementation requires
  the internal mixing and memory-hard construction, including ROMix and
  the Salsa20/8-based core. Although the stream-cipher component has
  some conceptual overlap with our Stream Ciphers material, the
  complete scrypt construction introduces additional material.

- **Project fit:** scrypt provides strong memory-hard password
  derivation and therefore fits our stolen-database threat well.
  However, it increases implementation and correctness-testing
  complexity compared with PBKDF2.

---

### Argon2 (Argon2d / Argon2i / Argon2id)

- **How it works:** Argon2 fills and processes a configurable amount of
  memory using a construction based on BLAKE2b. Its variants differ in
  how memory locations are selected during processing.

- **Argon2d:** uses data-dependent memory addressing. It provides strong
  resistance against password-cracking hardware but can introduce
  side-channel concerns in some environments.

- **Argon2i:** uses data-independent memory addressing, which improves
  resistance to certain side-channel attacks.

- **Argon2id:** combines aspects of Argon2i and Argon2d. It is commonly
  recommended for password hashing because it balances resistance to
  password-cracking hardware with side-channel considerations.

- **Important parameters:** memory cost, usually expressed in KiB; time
  cost, representing the number of passes; parallelism, representing
  the number of lanes/threads; the salt; and the desired output length.

- **Memory usage:** configurable and explicit. Memory usage is a central
  part of Argon2's design rather than a side effect.

- **Why memory matters:** requiring significant memory for each password
  guess increases the hardware cost of running many guesses in
  parallel. This is particularly relevant when considering attackers
  using GPUs or specialized password-cracking hardware.

- **Standardization:** Argon2 was selected as the winner of the Password
  Hashing Competition and is specified in RFC 9106 [5].

- **Implementation difficulty:** the highest among the four standard
  alternatives we are considering. A complete implementation requires
  a correct BLAKE2b implementation in addition to Argon2's
  memory-filling, indexing, and parallelism logic. These components do
  not directly overlap with most of our course implementation work.

- **Project fit:** Argon2id provides very strong modern password-storage
  properties, especially against offline password guessing. However,
  implementing it correctly from scratch would create substantial
  implementation and testing work within our project timeline.

---

### Custom Construction on a Hash We Implement

- **How it works:** we could construct a password-derivation mechanism
  using a hash or HMAC primitive that we implement ourselves. A basic
  approach could perform many iterations involving the password, salt,
  and our implemented cryptographic primitive.

- **Memory usage:** this depends entirely on our design. A simple
  repeated-hash construction would be iteration-based and would not
  automatically become memory-hard.

- **From-scratch advantage:** this option would allow us to reuse
  primitives that we already implement and could contribute strongly
  toward our project's 70%-from-scratch requirement.

- **Main security concern:** a custom password construction would not
  have the same level of public analysis and standardization as
  PBKDF2, bcrypt, scrypt, or Argon2. Designing a genuinely secure
  memory-hard password KDF is substantially more difficult than simply
  adding memory operations to a hash loop.

- **Implementation difficulty:** variable. A simple iterative
  construction could be easy to implement, but designing and defending
  more advanced security properties would be significantly harder.

- **Project fit:** a custom construction may be attractive from an
  implementation and 70%-from-scratch perspective, but we would need
  to limit our security claims to properties that our actual
  construction can justify. We should not describe a custom design as
  memory-hard unless we can demonstrate and justify that property.

---

### Comparison Table

| Criterion | PBKDF2 | bcrypt | scrypt | Argon2 | Custom (own hash) |
|---|---|---|---|---|---|
| Memory-hard? | No | No by modern standards | Yes, configurable | Yes, configurable | Only if deliberately designed |
| GPU/ASIC resistance | Lower | Moderate | Strong | Strong | Depends entirely on design |
| Main tunable parameters | Iterations | Cost factor | N, r, p | Memory, time, parallelism | Defined by our design |
| Standard / documented reference | RFC 8018 [1], NIST SP 800-132 [2] | Original 1999 paper [3] | RFC 7914 [4] | RFC 9106 [5] | No independent standard |
| Implementation difficulty | Low | Moderate–High | High | Highest | Variable |
| Overlaps our course material? | Yes, especially hash/HMAC concepts | Limited; requires Blowfish | Partial | Limited; requires BLAKE2b and Argon2 logic | Yes, by definition |
| Reference testing available? | Yes | Yes | Yes | Yes | No independent vectors for our complete custom construction |
| Main project advantage | Simple and testable | Mature design | Memory-hard | Strong modern password protection | Strong from-scratch reuse |
| Main project concern | Not memory-hard | Extra Blowfish work; not memory-hard | Implementation complexity | Highest implementation complexity | Security assurance |

---

### Answering the Key Questions

#### What matters most for our threat model?

Our threat model includes the possibility that an attacker obtains the
server's credential database and performs offline password guessing.

For this threat, memory hardness is particularly useful because it
increases not only the computational cost but also the memory resources
required for each password guess. This makes large-scale parallel
guessing more expensive.

PBKDF2 increases the computational cost through repeated operations,
while scrypt and Argon2 additionally impose configurable memory costs.
bcrypt deliberately increases password-hashing cost but does not
provide modern configurable memory hardness.

---

#### How would we actually measure a work factor instead of guessing one?

We cannot select the final work factor from research alone because it
depends on the KDF we choose as a team and the performance of our actual
implementation.

After we select and implement the KDF, we will benchmark several
parameter values on our development machine and measure the password
verification time over multiple trials. We will then select a work
factor that makes password guessing deliberately expensive while
keeping legitimate login practical.

We will record the selected parameters, the machine used, the number of
trials, and the measured average verification time as part of our
experimental results during the implementation phase.

This means that the final SecureVault work factor will be based on our
own measurements rather than an assumed value copied from an external
source.

---

#### Salt Generation and Storage

All four standard alternatives use a unique salt for each password
record.

We should generate each user's salt using an operating-system
cryptographically secure random source. The salt should then be stored
alongside the user's password-derived verifier in the credential
record.

A candidate salt size for our design is **16 random bytes (128 bits)**.
The final value should be confirmed after we select the KDF and review
its specification.

The salt does not need to be secret. Its purpose is not to provide
another secret value like a password. Instead, a unique salt ensures
that two users who choose the same password do not automatically
produce the same stored password-derived value.

It also prevents attackers from efficiently reusing precomputed
password-hash tables across many credential records.

A conceptual credential record could therefore contain information
such as:

`username | salt | KDF parameters | password-derived verifier`

The exact byte-level credential format will be finalized after we
select the KDF.

---

#### Could the KDF Output Serve a Second Purpose?

The password-derived material could potentially be used as the basis
for protecting another secret, such as the user's stored private key.
However, we should not automatically use exactly the same derived key
bytes for multiple independent purposes.

A safer design is to separate the different cryptographic purposes. For
example, after obtaining password-derived material, we could use a
defined key-separation or derivation step to obtain distinct material
for password-related use and private-key protection.

This decision must be coordinated with Hala because her public-key track
produces the private key that our credential-protection design may need
to protect at rest.

We also need to define what happens when a user changes her password.
If the private key is protected using password-derived material, the
stored private key must remain usable after the password changes.
Therefore, our final design needs a password-change procedure that
updates the password-based protection of the stored private key without
unintentionally changing the user's long-term public-key identity.

The exact key hierarchy and re-protection procedure will be finalized
during our team design decision.

---

## Sources

The following references are used for details that are not fully
covered by our own course material.

[1] RFC 8018, *PKCS #5: Password-Based Cryptography Specification,
Version 2.1*. Defines PBKDF2.  
Accessed: 10 September 2026.

[2] NIST Special Publication 800-132, *Recommendation for
Password-Based Key Derivation*.  
Accessed: 10 September 2026.

[3] Provos, N. and Mazières, D., *A Future-Adaptable Password Scheme*,
USENIX Annual Technical Conference, 1999. Defines bcrypt.  
Accessed: 11 September 2026.

[4] Percival, C., *Stronger Key Derivation via Sequential Memory-Hard
Functions*, BSDCan 2009; see also RFC 7914, *The scrypt Password-Based
Key Derivation Function*.  
Accessed: 11 September 2026.

[5] Biryukov, A., Dinu, D., and Khovratovich, D., *Argon2: the
Memory-Hard Function for Password Hashing and Other Applications*;
see also RFC 9106, *Argon2 Memory-Hard Function for Password Hashing
and Proof-of-Work Applications*.  
Accessed: 11 September 2026.
---
## Topic 2 — Login Behavior and Failure Handling

**What to investigate:** how a login attempt should behave so that a
failed login (wrong password, or a username that doesn't exist at
all) doesn't reveal anything useful to an attacker — not through the
message shown, and not through how long the response takes.

**Questions you need to answer:**

- What is a concrete technique for making a "wrong password" response and a "no such user" response indistinguishable?
- What could accidentally leak timing information (e.g., short-circuit logic, database lookups only performed for existing users), and how would you avoid it?

**What to bring back to the team:**

- A concrete design for the login response flow, with the failure cases identified and how each is disguised.

**Findings:**

### Why a Correct KDF Alone Does Not Satisfy Section 5.2

Section 5.2 of the specification is explicit: a failed login must
reveal nothing about whether the account exists — "not through its
message, and not through how long it takes." This is a distinct
requirement from Topic 1's KDF choice. Even a perfectly-implemented,
correctly-parameterized KDF does not by itself guarantee this — the
*surrounding login logic* is what actually leaks or hides the
information, and it leaks in two independent ways that need separate
fixes: what the response **says**, and how long the response **takes**.

An attacker who can distinguish "wrong password" from "no such user" —
by message or by timing — can cheaply enumerate which usernames are
registered, which is a direct stepping stone toward a targeted
credential-guessing attack on those confirmed accounts [1].

### Technique 1 — A single, identical error message for every failure case

- **How it works:** the login endpoint returns exactly the same message (e.g., "invalid username or password") whether the username doesn't exist at all or the username exists but the password was wrong.
- **What it solves:** message-level enumeration — an attacker reading the response text alone learns nothing.
- **What it does not solve:** timing. Two requests can return identical text while still taking measurably different amounts of time, which is its own leak (see Technique 2).
- **Guidance:** this exact behavior — a generic message regardless of which credential was wrong — is the standard recommendation in OWASP's Authentication guidance and in NIST's digital identity guidelines for authenticator verifiers [1] [2].

### Technique 2 — A dummy KDF computation for non-existent usernames

- **How it works:** when the username lookup fails to find an account at all, the server does **not** short-circuit and respond immediately. Instead, it still runs the full KDF computation — using a fixed, pre-defined "dummy" salt and dummy target value that never correspond to any real account — before returning the generic failure message. This makes a "no such user" request take roughly the same amount of time as a "wrong password for a real user" request, since both now pay the same KDF cost.
- **Why this matters:** without it, a "no such user" response would return almost instantly (no expensive KDF ever runs), while a "wrong password" response would take exactly however long Topic 1's chosen work factor takes — a gap easily measurable over the network, even with an identical message.
- **Important detail:** the dummy computation must use the *same* parameters (work factor, output length) as real accounts, and the dummy salt/target must be fixed rather than derived from the attempted username — otherwise the dummy path itself could develop its own subtly different timing signature.

### Technique 3 — Constant-time comparison of the derived and stored verifier

- **How it works:** once the KDF output has been computed for an existing user, comparing it against the value stored in the credential record must not use an ordinary comparison that returns as soon as it finds the first differing byte. A naive byte-by-byte comparison leaks, through timing, roughly *how many leading bytes matched* — an attacker can exploit this to reconstruct the correct value one byte at a time, entirely separately from anything Techniques 1 and 2 fix.
- **Why it matters here specifically:** this is a narrower, smaller timing gap than Technique 2's (microseconds rather than the milliseconds a whole KDF run takes), but it is the same underlying class of problem — secret-dependent timing — that Kocher's original timing-attack work identified as exploitable given enough repeated measurements [3].
- **Practical note:** many languages and standard libraries provide a ready-made constant-time comparison function for exactly this purpose; we should check what our implementation language offers before writing one by hand, since a hand-rolled version is easy to get subtly wrong (e.g., an optimizing compiler can reintroduce an early exit the source code doesn't appear to have).

### Technique 4 — Equalizing the rest of the code path (optional, deeper layer)

- **How it works:** beyond the KDF step itself, every other piece of work the server does differently on success vs. failure — database writes, session-token issuance, audit logging — can also leak timing if it only happens on one branch. A more thorough design keeps the *shape* of the code path the same regardless of outcome, or adds a small artificial minimum-response-time floor so minor, unavoidable jitter (database engine behavior, network scheduling) is masked.
- **Trade-off:** meaningfully more implementation and testing effort for a smaller, harder-to-measure residual gap than Techniques 2–3 close. Worth flagging as a design question rather than assuming we need it.

### These are not competing alternatives — they close different leaks

Unlike Topic 1's KDF choice or the freshness mechanisms, these four
techniques are not mutually exclusive options to pick one from. Each
one closes a different, independent leak; a complete answer to Section
5.2 combines whichever subset is needed to close every leak the team
identifies, not a single "winner."

| Technique | Leak vector it addresses | Added cost | Implementation difficulty | Status |
| --- | --- | --- | --- | --- |
| Generic error message | Message-level enumeration | None | Very low | Necessary — no reasonable alternative |
| Dummy KDF computation for missing users | Large timing gap (whole KDF run) | One extra KDF computation per failed attempt on a non-existent user | Low–moderate | Necessary given Section 5.2's explicit timing requirement |
| Constant-time verifier comparison | Small timing gap (byte-by-byte comparison) | Negligible | Low, if a library function is available; moderate if hand-written | Necessary, and cheap to add |
| Equalized code path / response-time floor | Residual jitter from surrounding logic | Extra complexity, added latency | Moderate | Optional — a depth-of-defense decision for the team |

### Answering the key questions

- **What is a concrete technique for making the two failure responses indistinguishable?** Combine Technique 1 (identical message text) with Technique 2 (a dummy KDF computation run on every non-existent-username attempt, at the same cost as a real one) — together these close both the message-level and the large-timing-gap leaks that Section 5.2 specifically calls out.
- **What could accidentally leak timing, and how would we avoid it?** Three concrete places: (1) short-circuiting the database lookup and responding immediately when a username isn't found — avoided by Technique 2; (2) a naive early-exit comparison when checking the computed hash against the stored one — avoided by Technique 3; (3) any success-only side effects (session creation, logging) that add extra time only on the successful path — addressed only if the team decides Technique 4 is worth the added complexity.



## Sources

The following references are used for details that are not fully
covered by our own course material.

[1] OWASP, *Authentication Cheat Sheet*. Provides guidance on generic
authentication error messages and consistent login-response behavior
to reduce username enumeration.
Accessed: 10 September 2026

[2] NIST Special Publication 800-63B, *Digital Identity Guidelines:
Authentication and Lifecycle Management*. Provides guidance on
authentication verifiers and the handling of failed authentication
attempts.
Accessed: 10 September 2026

[3] Kocher, P. C., *Timing Attacks on Implementations of Diffie-Hellman,
RSA, DSS, and Other Systems*, Advances in Cryptology — CRYPTO '96.
Explains how secret-dependent execution time can leak information and
be exploited through timing attacks.
Accessed: 10 September 2026

---

## Topic 3 — Freshness and Anti-Replay

**What to investigate:** how the system detects and rejects a document
or protocol message that an attacker captured earlier and is
re-sending now ("replaying" it).

**Alternatives to compare (at minimum):**

- A monotonically increasing sequence number per sender/recipient pair
- A timestamp with an acceptance window
- A replay cache of previously seen object identifiers
- Some combination of the above

**Questions we need to answer for each alternative:**

- What state does it require, such as a counter, cache, or clock, and
  where would that state need to be stored?
- What happens if that state is lost, for example if a client is
  reinstalled or a server restarts? Does the mechanism fail open by
  accepting a replay, or fail closed by rejecting legitimate messages?
- Does it require synchronized clocks between parties? If so, is that
  a reasonable assumption for our system?
- How would the freshness field fit into the object/message format that
  Noura's track is designing?
- Where would the freshness value be written, authenticated, and
  checked during verification?
---

## Findings

### Why Replay Is a Distinct Problem from Confidentiality and Integrity

Encryption can prevent an attacker from reading a protected document,
while an authentication mechanism such as a MAC or digital signature
can detect unauthorized modification.

However, these mechanisms do not automatically prevent an attacker
from capturing a completely valid, correctly authenticated object and
sending the exact same object again later.

Because the replayed object has not been modified, its authentication
information may still verify correctly. The problem is therefore not
that the object is fake or modified, but that it is no longer fresh.

Freshness and anti-replay mechanisms are used to allow the receiver to
determine whether an authenticated object is new or whether it has
already been accepted before [1].

---

### Alternative 1 — Monotonically Increasing Sequence Number

- **How it works:** each sender maintains a counter for the relevant
  communication relationship, such as a sender/recipient pair. The
  counter increases whenever a new protected object is created.

  Every outgoing object carries its sequence number. The recipient
  stores the highest sequence number it has already accepted from that
  sender and rejects an object whose sequence number is not acceptable
  according to the selected policy.

- **State required:** the sender needs to store its current sequence
  number, while the recipient needs to store information about
  previously accepted sequence numbers for each sender.

- **Persistence requirement:** this state should survive program
  restarts. If it exists only in memory, closing and reopening the
  application could weaken the anti-replay mechanism.

- **Failure behavior if sender state is lost:** if the sender loses its
  counter and begins again from an old value, the recipient may reject
  the sender's new legitimate objects because their sequence numbers
  appear stale. This is a fail-closed behavior from a security
  perspective, although it creates an availability problem that would
  require a recovery or resynchronization procedure.

- **Failure behavior if recipient state is lost:** if the recipient
  forgets which sequence numbers were already accepted, an attacker
  may be able to replay an older authenticated object and have it
  accepted again. Therefore, recipient-side anti-replay state should be
  stored durably.

- **Clock synchronization:** not required. This is an important
  advantage because freshness does not depend on the sender and
  recipient having synchronized clocks.

- **Format fit:** the stored/shared object needs an additional sequence
  number field. The recipient-side last-seen state is stored separately
  and does not need to be part of every object.

- **Message reordering:** a simple policy that accepts only sequence
  numbers strictly greater than the highest value already accepted can
  reject legitimate messages that arrive out of order. If our final
  architecture needs to support reordering, we would need a more
  flexible acceptance policy, such as a sliding window.

- **Real-world precedent:** IPsec ESP uses sequence numbers together
  with receiver-side anti-replay processing, including a sliding
  acceptance window [2].

---

### Alternative 2 — Timestamp with an Acceptance Window

- **How it works:** every protected object contains a timestamp
  representing when it was created. The recipient compares this value
  with its own clock and accepts the object only if the timestamp falls
  within an allowed freshness window.

  For example, the receiver could reject objects that are too old or
  whose timestamps are implausibly far in the future.

- **State required:** a pure timestamp freshness check does not
  necessarily require persistent per-sender counter state. It mainly
  depends on access to a sufficiently reliable clock.

- **Failure behavior:** a timestamp by itself does not prevent an
  attacker from replaying a valid object while its timestamp is still
  inside the accepted window. Therefore, the size of the acceptance
  window creates a trade-off between tolerance for clock differences
  and the amount of time during which a replay could still be accepted.

- **Clock synchronization:** required. The communicating parties need
  clocks that are sufficiently close for the selected acceptance
  window.

- **Clock-related risk:** if the clocks differ too much, a legitimate
  object could incorrectly appear too old or too far in the future and
  be rejected.

- **Format fit:** the object needs a timestamp field, and that timestamp
  must be protected by the same integrity/authentication mechanism as
  the rest of the security-relevant metadata.

- **Real-world precedent:** Kerberos uses timestamps and defines
  acceptable clock-skew behavior as part of its authentication
  protocol [3].

---

### Alternative 3 — Replay Cache of Previously Seen Object Identifiers

- **How it works:** the recipient remembers an identifier associated
  with each accepted object. When another object arrives, the recipient
  checks whether its identifier has already been seen.

  If the identifier already exists in the replay cache, the object is
  rejected as a replay.

- **Possible identifiers:** depending on our final object format, the
  identifier could be a unique object identifier, nonce, sequence
  number, or another authenticated value that uniquely identifies the
  protected object.

- **State required:** the recipient needs a cache containing previously
  accepted identifiers.

- **Storage requirement:** the cache must be bounded or have a defined
  expiration/removal policy because storing every identifier forever
  would cause the cache to grow continuously.

- **Failure behavior if state is lost:** if the cache is stored only in
  volatile memory and is lost after a restart, the recipient may forget
  which objects were already processed and may accept a replay.
  Therefore, persistent storage may be necessary depending on how the
  mechanism is used.

- **Clock synchronization:** the duplicate-identifier check itself does
  not require synchronized clocks. A clock may be useful if timestamps
  are also used as part of the cache-expiration policy, but timestamps
  are not inherently required for replay-cache checking.

- **Format fit:** a replay cache does not necessarily require an
  entirely new object field if an existing authenticated identifier can
  be reused.

- **Real-world precedent:** Kerberos uses a replay cache in combination
  with its freshness mechanisms to reject repeated authenticators [3].

---

### Alternative 4 — Combination of Mechanisms

Instead of relying on only one mechanism, we could combine freshness
techniques.

For example, a sequence number could provide the main ordering and
anti-replay property while additional receiver-side state could support
a more flexible acceptance policy if required by our architecture.

A replay cache could also be combined with sequence numbers or
timestamps when there is a specific need to remember previously
accepted identifiers.

If timestamps are used, they could additionally limit how old an object
is allowed to be. However, this would introduce a clock-synchronization
assumption that does not exist with a sequence-number-only design.

Any replay cache we use must have a clearly defined policy for bounding
or removing entries so that the cache does not grow indefinitely.

Using multiple mechanisms may provide additional flexibility, but it
also increases implementation complexity, state management, testing
requirements, and the number of failure cases that we need to analyze.

Therefore, we should only combine mechanisms when the additional
mechanism solves a specific requirement that the primary mechanism
cannot handle by itself.

---

### Comparison Table

| Criterion | Sequence Number | Timestamp Window | Replay Cache | Combination |
|---|---|---|---|---|
| Requires synchronized clocks? | No | Yes | No for duplicate checking | Depends on mechanisms used |
| Main state required | Counter / last-seen state | Reliable clock | Cache of identifiers | Combined state |
| Persistent state needed? | Yes | Usually little protocol state | Yes if replay protection must survive restart | Depends on design |
| If recipient state is lost | Old objects may be accepted again | Timestamp check still works, but replay inside the valid window remains possible | Previously seen objects may be accepted again | Depends on state lost |
| If sender counter state is lost | New legitimate objects may be rejected as stale | Not applicable | Not applicable | Applies if sequence numbers are used |
| Clock dependency | None | Significant | None unless used for expiration | Depends |
| Message reordering | Simple highest-seen policy may reject reordered messages | Supported within time window | Can support it | Depends |
| Extra object field | Sequence number | Timestamp | May reuse an existing identifier | Depends |
| State growth | Very small | Very small | Must be bounded | Depends |
| Implementation complexity | Low–Moderate | Low | Moderate | Highest |
| Example precedent | IPsec ESP [2] | Kerberos [3] | Kerberos replay cache [3] | Protocol-dependent |

---

### Answering the Key Questions

#### What State Does Each Alternative Require, and Where Would It Live?

For the sequence-number approach, the sender needs to persist its
current counter and the recipient needs to persist the anti-replay
state associated with each sender.

For a timestamp-based approach, the main requirement is access to a
reliable clock rather than a large amount of persistent protocol state.

For a replay-cache approach, the recipient needs persistent or
otherwise appropriately managed storage containing identifiers for
objects that have already been accepted.

This state should be maintained by the trusted client side where
possible rather than relying on the untrusted server to enforce the
security property.

---

#### What Happens If State Is Lost?

State loss is one of the most important differences between the
alternatives.

With sequence numbers, loss of the sender's counter can cause new
legitimate objects to be rejected because they reuse values the
recipient considers old.

More importantly, loss of the recipient's last-seen state may allow an
old authenticated object to be accepted again.

With a replay cache, losing the cache means that the recipient may no
longer know which objects were previously processed.

A timestamp check has less persistent anti-replay state to lose, but a
timestamp alone still allows replay while an object's timestamp remains
inside the accepted time window.

Therefore, whichever mechanism we select, we need to define how its
state is stored and what happens after restart, reinstall, or state
loss.

---

#### Does the Mechanism Require Synchronized Clocks?

Sequence numbers do not require synchronized clocks.

Replay caches also do not inherently require synchronized clocks unless
timestamps are used for expiration or as part of the identifier policy.

Timestamp-based freshness does require clocks that are sufficiently
synchronized for the selected acceptance window.

For SecureVault, this is an important assumption because different
users may operate on different machines. Therefore, a timestamp-only
mechanism would require us to justify why the necessary clock
synchronization is reasonable for our architecture.

---

#### How Does This Fit into Noura's Object/Message Format?

The freshness value must be part of the protected object format.

If we use a sequence number, for example, the sequence number should be
included as an authenticated field rather than being left outside the
integrity-protected data.

Otherwise, an attacker who cannot modify the encrypted document itself
might still be able to modify the freshness information and attempt to
make an old object appear new.

The exact encoding and location of this field need to be coordinated
with Noura because her track defines the protected document and
metadata format.

The verification order also needs to be coordinated with Hala because
her track includes signatures and verification. We need to agree on
where freshness checking occurs relative to integrity and signature
verification in the final Retrieve/Verify flow.

---
## Sources

The following references are used for details that are not fully
covered by our own course material.

[1] Needham, R. and Schroeder, M., *Using Encryption for Authentication
in Large Networks of Computers*, Communications of the ACM, 1978.
Discusses authentication protocol freshness and replay-related problems.  
Accessed: 11 September 2026.

[2] RFC 4303, *IP Encapsulating Security Payload (ESP)*.
Describes sequence numbers and receiver-side anti-replay processing,
including an anti-replay window.  
Accessed: 11 September 2026.

[3] RFC 4120, *The Kerberos Network Authentication Service (V5)*.
Describes timestamp-based freshness, clock-skew considerations, and
replay-cache behavior.  
Accessed: 11 September 2026.

[4] RFC 8446, *The Transport Layer Security (TLS) Protocol Version 1.3*.
Provides an additional example of sequence-number-based record
processing within a connection.  
Accessed: 11 September 2026.
