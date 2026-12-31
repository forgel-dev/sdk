# Forgel SDK

Thin Python client library (SDK) for the Forgel daemon HTTP REST API contract.

The SDK is a thin client over the published daemon API contract. It contains no
engine logic, never uses engine internals, never invokes the engine's command
line as an intermediary, and never starts, stops, restarts or reports on the
daemon. Its only runtime dependency is the Python standard library.

## Requirements

- Python 3.11 or newer.
- A running Forgel daemon to talk to. The SDK does not start one; a call made
  while no daemon answers yields a clear daemon-unavailable failure instead.
- The Python standard library is the only runtime requirement. The package
  declares no third-party dependency, and installing it fetches no third-party
  package.

## Installation

The package builds and installs from this repository's sources without network
access, without a package index and without dependency resolution. From the
repository directory:

    python3 -m pip install --no-index --no-deps .

The installation needs no manual preparation beyond a Python runtime: there is
no environment to configure, no dependency to resolve by hand, and no token to
set up for same-machine access. Importing the package needs neither the Forgel
engine nor any other part of the product.

The distribution is named `sdk`, and its public import name is `sdk`.
`sdk.__version__` reports the version of the installed package in its PEP 440
form. It is the same version the installation records for the distribution,
and both come from one declared version value, so they cannot drift apart.

## First connection and first operation

On the same machine as a running daemon, connect without configuring anything:

    import sdk

    connection = sdk.connect()
    client = sdk.Client(connection)

    result = client.projects()
    print(result.ok)
    print(result.to_dict())

`sdk.connect()` finds the daemon of the current user's engine home
automatically. `sdk.Client` takes the authorized connection and exposes every
operation of the daemon API contract. `client.projects()` is one such
operation; it returns a structured `OperationResult` described below.

For a daemon on another machine, supply its protected address and an access
token:

    connection = sdk.connect(
        remote_address="https://daemon.example.com",
        token="replace-with-your-access-token",
    )
    client = sdk.Client(connection)

## The library's boundary

- The SDK works only through the published daemon API contract. It does not
  depend on engine internals and never calls the engine's command line.
- It never starts, stops, restarts, reconfigures or reports on the daemon. If
  nothing accepts a connection, or a listener does not answer as the daemon,
  the library raises a `DaemonUnavailableFailure` and starts nothing.
- It reaches the engine's configuration only through the engine's runtime
  settings operations. It never reads or writes configuration files, never sets
  or changes its own process environment for the engine and never invokes the
  engine's command line.
- It has no runtime dependency beyond the Python standard library.
- Every failure of a connection or an operation reaches the caller as a
  structured error, not as free-form text. The error groups and their
  identifying information are described under **Structured errors**.
- The library does not administer remote access tokens. The owner supplies the
  token; it travels only over the verified protected channel and is never sent
  in plaintext. The connection representation never discloses it, and a
  connection-stage refusal reported by the daemon has the token redacted from
  its message.

## Access to a daemon

### Same machine: automatic trusted access

`sdk.connect()` with no remote address and no token connects to the daemon of
the current user's engine home on the same machine.

- Same-machine access is automatic: the caller configures no token and no
  connection setting. The daemon records its local interface and its per-user
  local credential in the engine home, and the library obtains that local
  credential without any configuration step by the caller.
- The trust boundary is the current operating-system user and the local
  machine. The library uses the recorded local interface and local credential
  only when they are private to the current operating-system user and the
  recorded interface is on this machine: a loopback address, an address
  assigned to this machine, or a local host name that resolves only to
  addresses on this machine. Only addresses on this machine are ever
  contacted; a recorded address or name that is not on this machine, or cannot
  be shown to resolve only to addresses on this machine, is refused before
  anything is contacted.
- The listener is confirmed as the daemon of that engine home before the local
  credential is sent.
- `sdk.connect(engine_home=...)` selects another engine home on the same
  machine explicitly; `sdk.connect()` without it uses the current user's engine
  home.
- When no local daemon is recorded or nothing answers as the daemon, the
  caller receives a `DaemonUnavailableFailure` (`daemon_unavailable`). The
  library never starts a daemon in response.
- When the local access material is unusable for the current operating-system
  user — the credential is missing, the material is not private, the recorded
  interface is not local to this machine, or it cannot be read — the connection
  is refused with `RefusedLocalAccessFailure` (`refused_local_access`) before
  any connection is made.

The connection object reports `mode` (`"local"` or `"remote"`), `is_remote`,
`base_url`, `engine_home`, `instance` and `api_version`. Its string
representation never discloses the local credential or the remote access token.

### Remote daemon: explicit address and token

Remote access is explicit and requires both a protected address and an access
token:

    connection = sdk.connect(
        remote_address="https://daemon.example.com",
        token="replace-with-your-access-token",
    )

- `remote_address` is the `https://host[:port]` address of the daemon behind
  the owner's TLS-terminating proxy. It must use `https`, name a host with an
  optional port, and carry no path, query, fragment, user name or password.
- `token` is the access token the owner supplies; it must be a usable bearer
  credential, with no whitespace, control or non-ASCII characters.
- The library verifies the remote daemon's identity through the protected
  channel's certificate and host-name verification before sending the token.
  The token travels only over that verified protected channel and is never
  sent in plaintext.
- Supplying only one of the address and the token, or an empty one, is refused
  before any connection with `MissingRemoteSettingFailure`
  (`missing_remote_setting`).
- A malformed address is refused before any connection with
  `InvalidRemoteAddressFailure` (`invalid_remote_address`); an unusable token
  is refused before any connection with `InvalidRemoteTokenFailure`
  (`invalid_remote_token`).
- A peer whose identity cannot be verified is refused with
  `UnverifiedPeerFailure` (`unverified_peer`) before the token is sent.
- An unreachable or silent daemon gives `DaemonUnavailableFailure`
  (`daemon_unavailable`).
- A refusal reported by the daemon during connection gives
  `DaemonRefusedFailure` (`daemon_refused`) carrying the daemon's own failure
  code and message; the access token is redacted from that message.

`sdk.connect(..., timeout=...)` optionally bounds establishing the connection.
The timeout must be a positive finite number of seconds, and it bounds
connection establishment only: the work performed after the connection is
established is not cut short by it.

## Operations and structured results

`client = sdk.Client(connection)` invokes every operation of the published
daemon API contract. Each operation has one callable on the client whose name
is the operation name with hyphens replaced by underscores. The generic
`client.call(operation_name, params)` invokes any documented operation by name.

Operation parameters are passed as a mapping (`client.call`) or as keyword
arguments (`client.<operation>`). Optional parameters that the caller omits
are not sent. Parameter kinds are a text value (`string`), an integer
(`integer`), a boolean (`boolean`) and a list of text values (`strings`). All
parameters are optional unless marked required.

| Operation | Client callable | Parameters | Operation-specific result fields |
|---|---|---|---|
| `say` | `client.say(...)` | `text`, `project`, `session`, `actor` | `actions`, `request`, `changes`, `repo`, `queued`, `task`, `task_id`, `proposal`, `files` |
| `projects` | `client.projects(...)` | `session` | `session`, `projects` |
| `session` | `client.session(...)` | `session`, `project`, `release` (boolean) | `session`, `project`, `questions` |
| `use` | `client.use(...)` | `project` (required), `session` | `session`, `project` |
| `history` | `client.history(...)` | `session`, `limit` (integer) | `session`, `project`, `history` |
| `tasks` | `client.tasks(...)` | `project`, `session` | `project`, `tasks` |
| `active` | `client.active(...)` | `session` | `project` |
| `project-for` | `client.project_for(...)` | `folder` (required), `session` | `folder`, `project` |
| `questions` | `client.questions(...)` | `project`, `session` | `project`, `questions` |
| `answer` | `client.answer(...)` | `project`, `session`, `question_id` (required), `options` (strings), `text`, `decline` (boolean), `actor` | `project`, `question`, `decision` |
| `interrupt` | `client.interrupt(...)` | `request_id` (required), `project`, `session` | `request_id`, `interrupted`, `reason`, `operation`, `project` |
| `status` | `client.status(...)` | `project`, `session` | `project`, `release` |
| `task` | `client.task(...)` | `project`, `session`, `action` (required), `task_id`, `actor`, `notes`, `title`, `requirements` (strings), `acceptance` (strings), `constraints` (strings), `repo`, `test_command` | `project`, `task` |
| `plan` | `client.plan(...)` | `project`, `session`, `goal`, `status` (boolean), `max_tasks` (integer), `release_class`, `dry_run` (boolean) | `project`, `plan` |
| `pause` | `client.pause(...)` | `session` | `paused` |
| `resume` | `client.resume(...)` | `project`, `session` | `paused`, `session`, `project` |
| `settings-list` | `client.settings_list(...)` | `project`, `session` | `project`, `settings` |
| `settings-state` | `client.settings_state(...)` | `project`, `session` | `configured`, `missing`, `requirements`, `project` |
| `settings-get` | `client.settings_get(...)` | `key` (required), `project`, `session` | `project`, `setting` |
| `settings-set` | `client.settings_set(...)` | `key` (required), `value` (required), `project`, `session` | `changed`, `removed`, `restart_required`, `setting`, `project` |
| `settings-unset` | `client.settings_unset(...)` | `key` (required), `project`, `session` | `changed`, `removed`, `restart_required`, `setting`, `project` |
| `command` | `client.command(...)` | `argv` (required, strings) | `exit_code` |

The operation table is also available programmatically as `sdk.OPERATIONS`,
and the common result field names as `sdk.COMMON_RESULT_FIELDS`.

Every successful operation returns one structured `OperationResult`. It
carries the common outcome fields `ok`, `kind`, `text` and `error`, together
with every operation-specific field the daemon reported for that operation
(listed in the table). Its fields are available through mapping access and
attribute access, and `to_dict()` returns them as a dictionary; `operation_name`
names the invoked operation. A failed operation is never returned as a
successful result: it raises a structured `OperationError` instead.

The following local checks refuse a call before any request is sent:

- an operation name that is not part of the documented contract raises
  `UnsupportedOperationError` with the supported operation names in `details`;
- an unknown parameter, a missing required parameter, or a parameter of the
  wrong type raises `InvalidParametersError`;
- an empty `request_id` or a non-text `request_id` raises
  `InvalidParametersError`;
- an unusable `api_version` value raises `ValueError` in the local argument
  check; `sdk.connect` likewise refuses an unusable `timeout` value with
  `ValueError`.

## Structured errors

Every failure of a connection or an operation is a structured error object.
The groups below are distinguishable by their class, their stable code or
category, and the information they carry.

### Failures reported by the daemon

Operations that the daemon runs but does not complete raise a structured
`OperationError` (or one of its subclasses). It carries:

- `code`: the stable machine-readable failure code the daemon named, unchanged
  even when the library does not know that code;
- `message`: the daemon's message unchanged;
- `details`: every additional structured field the daemon attached to the
  failure;
- `result`: the operation's own failure `OperationResult` when the daemon
  reported one, otherwise `None`;
- `operation`: the name of the invoked operation.

The documented failure codes map to these subclasses:

| Code | Error class |
|---|---|
| `malformed_request` | `MalformedRequestError` |
| `unsupported_operation` | `UnsupportedOperationError` |
| `invalid_params` | `InvalidParametersError` |
| `operation_failed` | `OperationFailedError` |
| `interrupted` | `OperationInterruptedError` |
| `forbidden` | `ForbiddenError` |
| `internal_error` | `InternalError` |
| `unauthorized` | `UnauthorizedError` |
| `untrusted_peer` | `UntrustedPeerError` |
| `remote_access_disabled` | `RemoteAccessDisabledError` |
| `unprotected_channel` | `UnprotectedChannelError` |
| `version_mismatch` | `VersionMismatchError` |

A daemon failure code the library does not know raises `OperationError` with
that code unchanged. `StreamInterruptedError` (`stream_interrupted`) reports an
output stream that ended before the operation reported its terminal outcome. A
reply that cannot be read as the contract's structured reply raises an
`OperationError` with code `malformed_reply`.

### Failures detected locally before or without a daemon answer

These errors are raised by the library itself and are identifiable by their
class and code without any daemon message:

- `InvalidParametersError` (`invalid_params`) and
  `UnsupportedOperationError` (`unsupported_operation`) refuse a request before
  it is sent.
- `StreamInterruptedError` (`stream_interrupted`) reports a stream that ended
  before the operation's terminal outcome.
- Connection-time validation failures described below (`MissingRemoteSettingFailure`,
  `InvalidRemoteAddressFailure`, `InvalidRemoteTokenFailure`,
  `RefusedLocalAccessFailure`) are detected before any connection is made.
- `DaemonUnavailableFailure` (`daemon_unavailable`) reports that no daemon
  answered or that the listener did not answer as the daemon; the library does
  not start one.

### Connection failures

A failure to establish an authorized connection, or a connection lost while
answering a request, is a `ConnectionFailure`. It carries a `message` and a
stable `category` from `sdk.FailureCategory`:

| Category | Error class | Meaning |
|---|---|---|
| `daemon_unavailable` | `DaemonUnavailableFailure` | No daemon answered, or the listener did not answer as the daemon; the library does not start one |
| `refused_local_access` | `RefusedLocalAccessFailure` (a `DaemonUnavailableFailure`) | The local access material is unusable for the current user (missing credential, not private, not local to the machine or unreadable); the connection is refused |
| `invalid_remote_address` | `InvalidRemoteAddressFailure` | The remote address is not an `https://host[:port]` address |
| `missing_remote_setting` | `MissingRemoteSettingFailure` | A remote address or an access token is missing |
| `invalid_remote_token` | `InvalidRemoteTokenFailure` | The access token cannot be carried as a bearer credential |
| `unverified_peer` | `UnverifiedPeerFailure` | The protected channel's peer identity was not verified; the token is not sent |
| `daemon_refused` | `DaemonRefusedFailure` | The daemon refused the connection with its own `code` and `message` |

### Protocol incompatibility

A mismatch between the protocol version the client carries and the protocol
version the daemon speaks raises `VersionMismatchError`, whose code is
`version_mismatch`. It is distinct from every other failure and names the
mismatch: `client_version` is the version the client carried,
`supported_versions` holds the versions the daemon reported, and
`incompatibility_text()` renders the mismatch.

## Streaming a running operation's output

`client.stream(operation_name, params=None, *, request_id=None,
answer_input=False, api_version=None)` invokes any documented operation and
returns an `OperationStream` that delivers the running operation's output as it
is produced, without polling. `OperationStream` is an iterator and a context
manager.

- `stream.request_id` is the identifier the running request is named by while
  it is in flight. It is the `request_id` the caller supplied, or one the
  library names when the caller supplies none.
- Iteration yields an `OutputPiece` for each piece of output in production
  order and as soon as the daemon produces it. Each piece carries `channel`
  (`"stdout"` or `"stderr"`), `text`, `live` and `progress`. Plain output text
  is delivered unchanged in `text`, with `progress` equal to `None`. When the
  daemon attaches a structured progress record (a JSON object with a `kind`
  field), `progress` carries that record and `text` carries the record's
  `text` field when it has one. `live` is true for text the daemon streamed as
  it was written and false for a piece delivered whole.
- When the caller declared `answer_input=True` and the running request asks
  for the client's answer input, iteration yields an `AnswerInputRequest`
  carrying that request's `request_id`.
- Iteration ends with the single `OperationResult` of a successful operation.
  That terminal result is the operation's final outcome.
- A failed operation raises its structured `OperationError` instead of
  returning a terminal result. If the stream ends before the operation reports
  its terminal outcome, a `StreamInterruptedError` (`stream_interrupted`) is
  raised.
- `stream.close()` stops reading and releases the stream's connection at once
  without waiting for the operation to finish; leaving the `with` block does
  the same. After `close()`, iteration ends immediately.

Example:

    with client.stream("say", {"text": "summarise the release", "project": "alpha"}) as stream:
        for item in stream:
            if isinstance(item, sdk.OutputPiece):
                print(item.channel, item.text)
            elif isinstance(item, sdk.OperationResult):
                print("finished:", item.ok, item.text)

An interrupted operation is reported through the same stream as
`OperationInterruptedError`; see **Interrupting a running request**.

## Owner questions and answers

The owner's questions appear to a client as waiting questions:

    pending = client.questions(project="alpha")
    for question in pending.questions:
        print(question["id"], question["prompt"])
        print(question["options"])       # offered options, each with label and description
        print(question["multi_select"], question["free_text"])

`client.questions(project=..., session=...)` returns an `OperationResult` whose
`project` and `questions` fields hold the scope and the waiting questions.
There may be one question or several; without a project scope, questions from
every project are returned oldest first. Reading questions changes nothing.
Each question carries `id`, `agent`, `session`, `prompt`, `options` (each
option has a `label` and a `description`), `multi_select`, `free_text`,
`asked_at`, `status`, `answer` and `project`.

The caller delivers an answer with `client.answer(...)`, which returns an
`OperationResult` carrying `project`, the updated `question`, and `decision`:

    for question in client.questions(project="alpha").questions:
        if question["multi_select"] and question["options"]:
            outcome = client.answer(
                project="alpha",
                question_id=question["id"],
                options=[option["label"] for option in question["options"]],
                text="and the tests too",
            )
        elif question["options"]:
            outcome = client.answer(
                project="alpha",
                question_id=question["id"],
                options=[question["options"][0]["label"]],
            )
        else:
            outcome = client.answer(
                project="alpha",
                question_id=question["id"],
                text="use the second approach",
            )

- For a single-choice question, choose exactly one offered option (`options`
  with one label) or answer in free text (`text`), not both.
- For a multi-select question (`multi_select` is true), choose one or more
  offered options, and optionally add own text; own text alone is also
  accepted.
- The question's `free_text` field reports that the owner's own text is
  accepted as an answer.
- `decline=True` settles the question as declined; the declined question leaves
  the waiting list and can still be answered later.
- `actor` optionally states who is answering, and `session` selects the
  session as for other operations.
- Answering settles the question the same way for every client: the question
  leaves the waiting list and the waiting work receives the recorded decision.
  A question that already has an answer refuses a further answer or decline
  with `OperationFailedError`; a declined question refuses a further decline
  but can still be answered later. A refused answer (unknown question, an
  option that was not offered, a wrong number of options, or an answer mixing
  options and text where that is not allowed) raises `OperationFailedError`
  and leaves the question unchanged. While a question is waiting, the request
  that asked for the decision stays waiting; interrupting a running request
  leaves waiting questions unchanged.

The recorded `decision` carries `question`, `agent`, `prompt`, `multi_select`,
`declined`, `choices` (each with `label` and `description`), `text`, and
`own_text`.

### Answer input for a running request

A streamed request can ask the client for its answer input while it runs.
Declare that the client supplies answer input with `answer_input=True`:

    with client.stream(
        "say",
        {"text": "run", "project": "alpha"},
        request_id="run-1",
        answer_input=True,
    ) as stream:
        for item in stream:
            if isinstance(item, sdk.AnswerInputRequest):
                client.answer_input(request_id=item.request_id, data="go ahead\n")
                client.end_answer_input(request_id=item.request_id)
            elif isinstance(item, sdk.OutputPiece):
                print(item.text)
            elif isinstance(item, sdk.OperationResult):
                print("outcome:", item.text)

When the running request asks for input, the stream yields an
`AnswerInputRequest` carrying the request's identifier. The caller delivers a
piece of answer input with `client.answer_input(request_id=..., data=...)` and
states that no more input follows with `client.end_answer_input(request_id=...)`.
Each call returns an `OperationResult` acknowledging the accepted input or the
end of input. The answer is addressed to that request's identifier, which is
`stream.request_id` or the `request_id` the caller supplied. While the client
delivers answer input, the running request keeps delivering its output and its
terminal outcome on the same stream. A missing or empty `request_id` or
non-text `data` is refused with `InvalidParametersError` before any request.

## Interrupting a running request

`client.interrupt(request_id=..., project=..., session=...)` interrupts the
named running request. `request_id` is the running request's identifier,
supplied by the caller or read from `stream.request_id`; it is required and
must be non-empty.

The call returns an `OperationResult` carrying the common outcome fields plus
`request_id`, `interrupted`, `reason`, `operation` and `project`:

- When the running request is interrupted, `interrupted` is true and the
  request stops at its step boundary. Its open output stream ends and reports
  `OperationInterruptedError` (code `interrupted`), whose `result` carries
  `kind` `"interrupted"`, `interrupted` true, and the text delivered so far.
  An interrupted request is therefore reported as interrupted and remains
  distinguishable from a request that completed normally.
- When there is nothing to interrupt, the call still succeeds: `interrupted`
  is false and `reason` names why (`unknown`, `finished`, `already_interrupted`
  or `not_interruptible`). Repeated, unknown and finished interruptions are
  therefore safe to call.
- Project scope confines the interruption: a request is interrupted only in
  the project whose scope matches it.

    outcome = client.interrupt(request_id="run-1", project="alpha")
    if outcome["interrupted"]:
        print("the request will stop at its next step boundary")

## Runtime settings and the configured state

The library reads and changes the engine's configuration only through the
engine's runtime settings operations. It never reads or writes configuration
files, never sets or changes its own process environment for the engine and
never invokes the engine's command line. The engine owns the settings catalog,
the validation of a value, the precedence, the restart requirement and the
secret store. The same operations, with the same parameters, outcomes and
refusals, serve a same-machine connection and a connection to an engine on
another machine.

- `client.settings_list(...)` returns `kind` `"settings"`, `project` (an object
  with `id` and `name`, or `None` when no project is set) and `settings`, the
  list of catalog settings. Listing is read-only.
- `client.settings_get(key=..., ...)` returns `kind` `"setting"`, `project` and
  `setting`, reported exactly as the listing reports that setting. Reading is
  read-only.
- `client.settings_set(key=..., value=..., ...)` stores a value and returns
  `kind` `"setting"`, `changed`, `removed`, `restart_required`, `setting` after
  the change and `project`.
- `client.settings_unset(key=..., ...)` removes a stored value and returns the
  same outcome fields, with `setting` reporting the effective value and source
  that now apply.
- `client.settings_state(...)` reports whether the engine is configured, with
  `kind` `"configuration"`, `configured`, `missing` (the canonical setting names
  that must still be set) and `requirements` (one object for each of
  `model.api_key`, `models.base_url` and `models.default` with `key`,
  `satisfied`, `source` and `secret`), together with `project`. The engine
  produces the report without a model call; the library never determines
  configuredness itself.

Every catalog setting is one object with these fields:

| Field | Meaning |
|---|---|
| `key` | The canonical setting name; only this name addresses the setting in these operations. |
| `kind` | The value type: `string`, `boolean`, `integer`, `number`, `choice` or `list`. |
| `validation` | The validation rule the value must satisfy. |
| `scope` | `engine` (engine-wide), `project` (one project) or `secret` (the engine's secret store). |
| `description` | What the setting controls. |
| `secret` | `true` when the setting is a secret. |
| `restart` | `true` when a change applies only after the engine restarts. |
| `aliases` | The external override names (environment variable names) the engine understands; an alias is never a setting name of these operations. |
| `default`, `has_default` | The declared default and whether the setting declares one. |
| `value` | The effective value; a secret's value is `********` when present and `null` when none is set. |
| `source` | Where the effective value comes from: `environment`, `stored`, `default` or `none`. |
| `stored`, `stored_value` | Whether a value is stored in the stored configuration or the engine secret store, and the stored value beneath the effective one. |
| `override` | `true` when an outside value is in force above a stored value. |
| `present` | Whether a value is present, including a secret's presence. |

The precedence is an outside value over a stored value over the declared
default. A setting reports the source of its effective value, so an outside
value in force is visible to the caller: `value` is that outside value,
`source` is `environment`, and `stored_value` shows the stored value beneath
it. Setting a value reports the resulting effective state, with
`restart_required` true when the change applies only after the engine restarts
and the outcome text saying so. Removing a stored value reports what now
applies — the overriding outside value or the declared default — with the same
restart notice; whether removing a value that is not stored succeeds or fails
is the engine's answer, delivered unchanged.

Secrets are never disclosed by the library. A secret setting's value appears
only in the masked form the engine reports, both in the listing and when
reading one setting. A secret value supplied when setting a setting travels to
the engine and is never repeated in the returned outcome, in any error or in
the textual representation of any result, error or library object; the library
never reconstructs, stores or caches it.

A setting key or a value the engine refuses raises `InvalidParametersError`
carrying the engine's message unchanged and every attached field — the
`setting`, the `reason` and, where the engine names it, the `parameter` — and
changes nothing. A settings call made when no engine answers raises
`DaemonUnavailableFailure` and starts nothing.

Example:

    listed = client.settings_list(project="alpha")
    for setting in listed.settings:
        print(setting["key"], setting["value"], setting["source"],
              setting["description"])

    outcome = client.settings_set(key="models.default", value="gpt-4o")
    print(outcome.changed, outcome.restart_required, outcome.setting["source"])

    state = client.settings_state(project="alpha")
    if not state.configured:
        print("the engine is not configured; set", ", ".join(state.missing))

## Live work-event feed

`client.work_events(project=..., api_version=...)` opens the daemon's live
work-event feed as a `WorkEventStream`, an iterator and context manager. Pass a
`project` to scope the feed to one project, or omit it to cover every project.

Every fresh subscription opens in this order:

1. `SubscriptionAcknowledgement` — the daemon's acknowledgement. It carries
   `project` (the scoped project, or `None` when the subscription covers every
   project) and `all_projects`; every field the daemon sent remains available
   through mapping access.
2. One `ProjectState` for each project in scope — a fresh snapshot of the
   current state of that project. It carries `project`, `work` (active work),
   `tasks` and `releases`; every other field the daemon sent remains available
   through mapping access and `to_dict()`.
3. `WorkEvent` — each subsequent work event as it arrives. It carries `kind`,
   `project`, `release`, `task` and `stage`; every other field the daemon sent
   remains available through mapping access and `to_dict()`.

Events reach the caller as they arrive, in order and without waiting for the
stream to end. A fresh subscription always delivers a fresh snapshot of the
current state before any subsequent event, so events missed while disconnected
never have to be reconstructed.

When an accepted subscription loses its connection — the daemon closes the
stream, the connection breaks, or the stream ends while the caller has not
stopped it — the library reconnects automatically by opening a fresh
subscription. That fresh subscription presents its own acknowledgement and a
fresh snapshot of the current state before further events; no event or state
from an earlier subscription is replayed or carried over. A subscription
refused by the daemon ends the stream with a structured error carrying the
daemon's own failure code and message and is never retried, including when the
refusal happens during reconnection. Opening the feed against a daemon that
does not answer raises `DaemonUnavailableFailure`. A protocol version mismatch
raises `VersionMismatchError`.

The caller controls the feed:

- `stream.stop()` (also `stream.close()`) ends the stream at once, from the
  consuming thread or from another thread, including while the stream is
  waiting for the next event or before another reconnection attempt. It
  releases the open connection, and no further item is delivered.
- Because `stop()` works from another thread while the stream waits for the
  next event, a lost connection never leaves the caller waiting indefinitely;
  using the stream as a context manager also stops it on exit.

Example:

    with client.work_events(project="alpha") as events:
        for item in events:
            if isinstance(item, sdk.ProjectState):
                print("state of", item.project, item.tasks, item.releases)
            elif isinstance(item, sdk.WorkEvent):
                print(item.kind, item.task, item.stage)

## Protocol version compatibility

The protocol version of the approved daemon API contract that the library
implements is API version **1**. It is available as `sdk.API_VERSION`, and
`sdk.SUPPORTED_API_VERSIONS` lists the versions the library speaks.

- Every request states the protocol version the library speaks unless the
  caller states another version for that call with `api_version=...`. A caller
  stated version is carried unchanged and is never validated against the
  versions the library speaks.
- The daemon reports its protocol version on replies, and the library checks
  the reported version of every operation result, output frame and work-event
  frame before using its outcome.
- A reply reporting an unsupported protocol version, reporting no version at
  all, or a daemon refusal of the carried version raises one clear
  `VersionMismatchError`. It names the mismatch: `client_version` is the
  version the client carried, `supported_versions` holds the versions the
  daemon reported or is empty when it reported none, and the error text states
  both sides. Its code is `version_mismatch`, which distinguishes it from every
  other failure.
- The library never retries a call with another protocol version.
