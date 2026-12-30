# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-30

### Added

- Reach a local daemon addressed by a local name without leaving the machine — A client that connects to a daemon on the same machine addressed by a local name reaches that daemon over the local machine, and no connection attempt is made to an address outside the machine. The client library's own remote-connection and streaming checks pass.


## [0.1.0] - 2026-12-26

### Added

- Carry owner questions, answers and request interruption over the SDK — The SDK reads the pending owner questions — for one project, or all projects when none is set — answers them with a chosen option, a multi-select set, the owner's own text or a decline, delivers answer input to a running request that asks for it, and interrupts an in-flight request by the identifier the caller supplied, reporting the interrupted outcome together with the answer text already delivered.
- Document the SDK's installation and every capability — The repository README and documentation describe installing the package and using the SDK: same-machine automatic access and remote address-and-token access, every operation with its structured result and structured error, streaming of operation output and of the live work-event feed including reconnection, owner questions and answers, request interruption, and protocol version compatibility. Documentation is text and is accepted by review only.
- Establish an authorized connection to a local or a remote daemon — The SDK connects to a same-machine daemon automatically with no token configured by the owner — finding the engine home's per-user local credential, refusing an endpoint or credential that is not private to the current user or that names a non-loopback address, confirming the listener answers as that daemon before the credential is sent, and failing with a clear daemon-unavailable error when nothing answers or the answer is not the daemon — and connects to a remote daemon given an explicit https address and access token, refusing a malformed address or a missing address or token before any connection and sending the token only over a certificate-verified channel. The SDK never starts, stops or reconfigures a daemon.
- Invoke every contract operation with structured results, structured errors and version checking — Every operation of the published daemon API contract is callable through the SDK and returns a structured result carrying the contract's common and operation-specific fields, while every failure is raised as a structured error carrying the daemon's stable error code — refusal, unsupported operation, invalid parameters, operation failure, interrupted, forbidden, internal error and the access refusals — so a caller never parses free text. Every request states the contract version the library speaks, every reply's version is checked, and a version the library does not support produces one clear incompatibility error naming the client version and the versions the daemon supports.
- Make the SDK an installable, dependency-free Python package — The sdk repository yields a real installable Python package: a distribution whose only runtime requirement is the Python standard library, installable offline into an isolated environment without network access or dependency resolution, importable afterwards, and able to report its own version. This is the carrier of every other SDK capability and delivers the packaging and installation the owner asked for.
- Stream a running operation's output and progress as it is produced — A long-running operation exposes its output and progress pieces to the caller as the daemon produces them, before the operation ends, followed by its single terminal result; the caller reads them incrementally and can stop reading without corrupting the connection state. This gives the client and scripts real-time partial output instead of one final reply.
- Stream the daemon's live work-event feed with reconnection and a fresh snapshot — The SDK opens the daemon's live work-event stream, optionally scoped to one project, delivers the subscription acknowledgement, the initial state snapshot of each project in scope and subsequent events as they happen, and after a dropped connection reopens a fresh subscription that delivers a fresh snapshot before further events, continuing until the caller stops it. A refused subscription surfaces as a structured error instead of a silent empty stream.
