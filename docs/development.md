# Working on this library

For people and programs that change the code. How to use the library is in the
[package documentation](https://pkg.go.dev/github.com/mithro/go-netgear-switch-library).

## The rules

1. **Say what is known, and how.** Measured on a switch (which, with what firmware, when),
   read in a manual, taken from another project, or assumed. The comment beside the code says
   which.
2. **No fallback that hides an error.** A call uses one protocol. If that cannot do it, or the
   answer is not understood, the caller gets an error that says what was asked and what came.
3. **What a switch does not report is nil,** never 0, off or empty.
4. **A refusal needs a reason.** "The switch cannot do it" needs a capture that shows it. If
   nobody has looked, the answer is `SupportUnverified`, with what is still to be recorded.
5. **A write changes nothing else, is read back, and is never sent twice** when it is not
   known whether the first one arrived.
6. **Models differ, also within a family.** The two M4300s have different firmware, and what
   holds for one has to be checked on the other.
7. **The same as Python.** This library and
   [python-netgear-switch-library](https://github.com/mithro/python-netgear-switch-library)
   have the same names, fields and units. A difference on purpose goes into
   [cross-language-divergences.md](cross-language-divergences.md), with the reason.

## Checks

    make fmt-check vet lint cover

CI runs the same, and `go vet` for Windows and macOS. At least 90 % of the code has to be
covered by tests. `make` limits the memory and processor time of what it runs; `JAIL=` turns
that off.

    make python-reference
    make crosslang

The first fetches the Python library at the commit in `test/crosslang/PYTHON_COMMIT`, the
second runs each library against the other's simulated switches. It needs git, uv, net-snmp
and Linux. A difference that is meant is listed in `test/crosslang/known.go`, and the test
fails when it goes away.

These parts are generated, and a test fails if they are out of date:

| Command | Writes |
|---|---|
| `go generate ./capabilities` | the support tables in that package's documentation, the table of models in the README, and the tables in [models.md](models.md) |
| `go generate ./virtual` | `virtual/answers.go`, the table of what each new simulated switch answers |

A test also fails if an exported name or a package has no comment, or if a link in the
README, in [models.md](models.md), in [recording.md](recording.md) or on this page leads
nowhere.

## The simulated switch

Package `virtual` is only of use if it behaves like the real one.

- If a real switch and the fake differ, the fake is wrong. Do not change what a test expects,
  and do not make the library more lenient, to fit the fake.
- It refuses what the switch refuses, in the same way.
- Its values come from captures. Do not work one out with the formula that the library uses:
  both would then be wrong together.
- There is one `State` behind all protocols. A new setting gets one field there, and an entry
  in `facade_one_state_test.go`, which writes it over each protocol and reads it over all.
- Where nobody knows what the switch does, the fake says so in a comment.

## Recording a switch

`gngsw record DIRECTORY` does it by reading only, and [recording.md](recording.md) says how,
what each model needs, and what is not taken out by itself. Each section of
[models.md](models.md) says what is still missing. What `gngsw record` does not ask for has to
be saved by hand.

Only with the owner's yes, and only commands and requests that read. **A login to the web UI
can save the configuration,** which it does on the S3300, see
[WEB-2](hardware-findings.md#web-2-2026-12-30-a-login-to-the-s3300s-web-ui-saves-the-configuration).

1. Note the model, the firmware and the date.
2. Save the answer as it came, byte for byte. Do not tidy it.
3. Remove passwords, SNMP communities, keys and serial numbers before it is committed. A saved
   configuration has them, and so can a page of settings.
4. Put it into the `testdata` directory of the package that reads it, and say in the README
   there where it comes from. Pages of other projects keep their licence and notice.
5. Write a test of the parser that reads this file.
6. Add what was learned, and what is still open, to
   [hardware-findings.md](hardware-findings.md).

What is wanted is listed there under "To record".

## Adding a model

These steps were tried with made-up models. Some tests cannot pass before the Python library
has the model too, see the last step.

1. `model/registry.go`: key, name, ports and protocols. Leave `Verified` false until there is a
   capture. A `sysObjectID` goes into package `snmp` only if a switch gave it.
2. `model/registry_test.go`: the same in `wantModelsInOrder`, and the number of models, which
   stands there in several tests.
3. The protocols that it has: `webui/endpoints.go` for the pages, `fastpath/spec.go` for the
   commands. SNMP and NSDP need nothing for the standard parts.
4. Look for the key of the most similar model in all of the code, and for beginnings such as
   `"m4300"`: `git grep -n '"m4300' -- '*.go'`. Some places in the library and in the fake
   choose by key. A model that is not named there gets the default without a word.
5. `virtual/seed.go`: the state that the fake starts with, from the capture, and a line in
   `BuildState`. A model with HTTPS also needs its versions of TLS in `virtual/httpsface.go`.
   Without a seed `go generate ./virtual` stops and names each read that has no answer; with no
   capture to seed from, put the model into `noSeedYet` in `facade_new_fake_test.go`, with the
   reason.
6. [models.md](models.md): a heading with the key and two marker lines, as for the other
   models, and around them what to look out for, what was measured and what is not known. Add
   it to the table under "Before you change something" too.
7. `go generate ./capabilities ./virtual`, then read what changed in the tables. Each "no" and
   "?" needs a reason that is true for this model.
8. `go test ./...`. Tests with a list or a number of models fail and say what they miss, for
   example `TestPresentedOnEveryModel`, and with a web UI or a command line
   `TestHTTPSpecsKeysAreCanonical` and `TestCliModelSpec_FourInstances`. Add the model there. Do
   not make a test skip it.
9. **The Python library needs the model too, and first.** Three tests compare all models with
   it: `TestGoMatrixMatchesPinnedPythonMatrix` in `capabilities`, and
   `TestModelsTextMatchesPython` and `TestModelsJSONMatchesPython` in `cmd/internal/fmtx`. Once
   Python has it, put that commit into `test/crosslang/PYTHON_COMMIT`, copy Python's
   `parity/capabilities.json` over `capabilities/testdata/python_matrix.json`, and take the
   expected text of the other two from Python's `ngsw models`. Then run `make python-reference`
   and `make crosslang`. **There is no list yet for a model that only this library has:**
   `pendingInPython` in `capabilities/pending_test.go` is for operations. Until somebody writes
   one, such a model cannot be merged.
