# Research and Investigation Phase

## 1. Purpose of This Folder

As the SecureVault team, we are required to make several important **cryptographic, security, and architectural decisions** before beginning the final implementation.

These decisions include the main design questions presented in **Section 7 of the SecureVault project specification**, such as:

* Password and credential protection
* Document encryption
* Public-key cryptography
* Public-key trust
* MACs versus digital signatures
* System architecture

Our project planning also identifies several closely related decisions that must be investigated before we finalize the system design, including:

* Key hierarchy and key management
* Nonce and IV generation and handling
* Freshness and anti-replay protection
* Metadata binding
* Authentication behavior
* Failure and error handling
* Dependencies between different cryptographic components

We do not want to make these decisions immediately or select an algorithm simply because it appears suitable at first glance. Before making a final choice, we want to understand the available alternatives, how they work, their security properties, their limitations, and how well they satisfy the requirements of SecureVault.

For this reason, this folder contains our **research and investigation work before any final design decision is made**.

It is intentionally kept separate from both:

* **Final Design Decisions** — what we ultimately decide to use and why.
* **Implementation** — how those decisions are translated into code and integrated into SecureVault.

The goal of this phase is to give us enough technical evidence and understanding to make **informed, consistent, and defensible decisions as a team**.

---

## 2. What This Phase Is

This folder represents our **pre-decision investigation phase**.

During this phase, each of us investigates a specific security track in depth and prepares the information that we will later use during our joint decision meeting.

Our goal is to answer questions such as:

* What approaches are available?
* How does each approach work?
* What security properties does each approach provide?
* What are the advantages and disadvantages of each alternative?
* What attacks, weaknesses, or misuse cases must we consider?
* What parameters or implementation details matter?
* What does the course material recommend or explain?
* Which alternatives appear suitable for SecureVault?
* Which alternatives appear less suitable, and why?
* What questions cannot be answered independently?
* Which decisions depend on another member's research track?
* What still needs to be discussed before we can make a final decision?

The output of this phase should therefore be **evidence and analysis that support our decisions**, rather than the decisions themselves.

---


## 3. Research Ownership

We divide the investigation into three main security tracks so that each area receives focused attention.

| Research File | Owner                      | Primary Research Areas                                                                                     |
| ------------- | -------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `nada.md`     | **Nada Taleeb (1231555)**  | Credential protection, password KDF, authentication logic, freshness, and anti-replay protection           |
| `noura.md`    | **Noura Nateel (1231358)** | Symmetric document encryption, integrity/authenticated encryption, nonce/IV handling, and metadata binding |
| `hala.md`     | **Hala Sarsour (1230058)** | Public-key cryptography, elliptic-curve/RSA parameters, digital signatures, and public-key trust           |

Each of us is responsible for completing our assigned research file and preparing our findings before the team decision meeting.

This division does **not** mean that only one person needs to understand each security area. It simply gives each research track a clear owner during the investigation phase. Afterward, we will review the findings together so that all three of us understand the final SecureVault design.

---

## 4. Structure of Each Research File

To make our research easy to review and compare, `nada.md`, `noura.md`, and `hala.md` should follow a consistent structure.

### 4.1 Assigned Research Track

Each file begins with a short description of the security area being investigated and its relationship to SecureVault.

### 4.2 Course Material to Review First

Before using external sources, we first review the relevant:

* Course lectures
* Course slides
* Textbook material provided for the course
* SecureVault project specification

This helps us keep our terminology and reasoning consistent with ENCS4320.

### 4.3 Topics to Investigate

Each assigned topic should have its own clearly identified section.

For every topic, we should investigate:

* The purpose of the security mechanism
* How it applies to SecureVault
* Available approaches or algorithms
* How each relevant alternative works
* Security properties provided
* Advantages and disadvantages
* Important parameters
* Security assumptions
* Known limitations
* Relevant attacks or misuse cases
* Implementation considerations
* Dependencies on other parts of SecureVault
* Questions that still require a team decision

### 4.4 Alternatives and Trade-offs

Where multiple solutions are possible, we should compare them rather than immediately selecting one.

The comparison should consider relevant factors such as:

* Security guarantees
* Suitability for SecureVault
* Implementation complexity
* Performance
* Key or parameter requirements
* Misuse resistance
* Interaction with other cryptographic components
* Compatibility with project requirements
* Compatibility with the project's implementation constraints

The purpose is not to find an algorithm that is simply “good,” but to understand **which alternative is most appropriate for our particular system and why**.


### 4.5 Summary for the Team Decision 

At the end of each research file, we prepare a concise summary containing:

| Item                | What We Record                                                      |
| ------------------- | ------------------------------------------------------------------- |
| Topic               | What was investigated                                               |
| Main Alternatives   | The important options considered                                    |
| Key Findings        | The most important result of the investigation                      |
| Major Trade-offs    | What we gain or lose with each important option                     |
| Security Concerns   | Risks or requirements we must remember                              |
| Candidate Direction | The strongest candidate, if the research supports one               |
| Open Questions      | What still requires team discussion                                 |
| Dependencies        | Which other research track or system component affects the decision |

This summary allows us to review the three research tracks efficiently during our joint meeting while keeping the detailed investigation available in each individual file.

---

## 5. Cross-Track Dependencies

Although we divide the research among three members, SecureVault's security mechanisms are interconnected.

A decision in one research track may directly affect another.

For example:

* Document-key protection may depend on both our **symmetric encryption design** and our **public-key mechanism**.
* Metadata protection may interact with **authenticated encryption**, **digital signatures**, and **freshness protection**.
* Authentication may depend on how we design **credential storage**, **session state**, and **anti-replay mechanisms**.
* Key management may depend on both **password-derived keys** and **public-key cryptography**.

If one of us discovers a question that depends on another research track, we should **not make that decision independently**.

Instead, we record it as:

> **OPEN CROSS-TRACK QUESTION**

and briefly explain:

* What the question is
* Which research tracks are involved
* Why the decision affects multiple components
* What information we need before resolving it

We will resolve these dependencies together during the team decision phase.

---

## 6. Source Priority

We follow a clear source priority during our research.

### Priority 1 — Course Material

We begin with:

1. The official SecureVault project specification
2. ENCS4320 lecture slides
3. Course notes and provided textbook material

These are our primary references for the cryptographic concepts and terminology used in the project.

### Priority 2 — External Sources When Necessary

If the provided course material does not contain enough information to investigate an important implementation detail, parameter, standard, security consideration, or tool, we may consult appropriate external sources.

When external information is necessary, we should clearly identify it in our research notes.

This allows us to distinguish between:

**Course Material → External Supporting Information → Our Analysis → Final Team Decision**

We should also record the source used so that important technical claims can later be verified.

---

## 7. Individual Research Responsibilities

During this phase, each of us owns one research file:

* **Nada → ****`nada.md`**
* **Noura → ****`noura.md`**
* **Hala → ****`hala.md`**

We complete our own assigned investigation and findings.

We do not fill in another member's findings or make decisions on another member's behalf.

However, we are encouraged to identify connections between our research areas and record any dependencies or questions that need to be discussed together.

Our individual responsibility during this phase is therefore:

**Investigate → Compare → Analyze → Document Findings → Identify Open Questions**

Not:

**Investigate → Make the Final Decision Alone**

---

## 8. What Happens After This Phase

Once all three research files are complete, **we will hold a joint team decision meeting**.

During this meeting, we will:

1. Review the findings from all three research tracks.
2. Compare the important alternatives.
3. Discuss the security and implementation trade-offs.
4. Resolve open questions.
5. Resolve cross-track dependencies.
6. Check that our choices work together as one consistent SecureVault design.
7. Agree collectively on the final cryptographic, security, protocol, and architectural choices.
8. Record the selected choices and their justification in our separate design-decision documentation.

---

## Final Goal of This Folder

The goal of this folder is not simply to collect information.

It exists to ensure that the important security decisions in SecureVault are based on **structured investigation, comparison, technical reasoning, and team discussion** rather than arbitrary or premature choices.

By completing this phase first, we create a clear and traceable path from:

**Research → Evidence → Discussion → Decision → Design → Implementation**

This gives us a stronger foundation for implementing SecureVault consistently and for explaining and defending our design choices later in the project report, live demonstration, and presentation.
