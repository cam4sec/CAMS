# CAMS architecture

CAMS computes the security criticality of every method of a program: the WiSeM metric, the hierarchical
CAMS model and the SCIS score. The computation itself does not depend on any programming language or analysis
framework. Everything that is language or framework specific lives in a **code front end** or an **SRM provider**.

```
 code front end  ─►  program facts     (methods, call sites, annotations, line numbers)
 SRM providers   ─►  CAMS SRM format    (every SRM says how it is matched)
                          │
                          ▼
 CAMS core: SRM catalog + matching  ─►  SRM occurrences per method  ─►  WiSeM, SCIS, output files
```

## Maven modules

| Module | What it contains | May depend on |
|---|---|---|
| `cams-api` | Contracts and interfaces: program facts, CAMS SRM format, `CodeFrontend`, `SrmProvider`, `CallSiteMatcherFactory` | nothing |
| `cams-core` | WiSeM, CAMS model, normalisation, classification, SRM catalog and generic matchers, output files, configuration | `cams-api` and generic libraries (no Soot, no SecuCheck) |
| `cams-frontend-soot` | Code front end for Java bytecode with Soot (`java-soot`) | `cams-api`, Soot, JimpleProvider |
| `cams-srm-providers` | SRM providers: `SWAN`, `SECUCHECK`, `SPRING_ANNOTATIONS`, `CAMS`; the default SRM files | `cams-api`, SRM catalog and SecuCheck libraries |
| `cams-cli` | Command line tool: reads the configuration, loads SRMs and the front end, runs the core; builds the runnable jar | all modules |

Build everything with `mvn package` in this folder. The runnable jar is
`cams-cli/target/cams-1.0-SNAPSHOT-jar-with-dependencies.jar`. It is used exactly like the jar of earlier versions:
`java -jar cams-1.0-SNAPSHOT-jar-with-dependencies.jar -c config.yml`.

## Program facts (code front end contract)

A front end implements `de.upb.ra.api.frontend.CodeFrontend`:

* `getApplicationUnits()`: the classes (or modules) of the program, in a stable order.
* For every method (`MethodFacts`):
  * `getMethodId()`: the canonical id used in all output files and in the ground truth. For Java it is the Soot
    signature without angle brackets, for example `org.example.Foo: java.lang.String bar(int)`. A new Java front end
    (for example one based on an AST) must produce exactly this format so the results stay comparable.
  * `getCallSites()`: every call with the called method (in the front end's notation) and the line number.
  * `getMethodAnnotations()` and `getParameterAnnotations()`: fully qualified annotation names.
  * `getFirstSourceLine()`: used as the line of SRMs that have no call site, such as annotations.
* `getSignatureNotation()`: the notation of method ids and call targets, for example `soot`.
* `getAdditionalMatcherFactories()`: optional matchers that only this front end understands.

## CAMS SRM format

Every SRM is an `SrmDefinition`:

| Field | Meaning |
|---|---|
| `id` | Name of the SRM in the output files (for signatures: the signature) |
| `matchKind` | How it is matched: `METHOD_SIGNATURE`, `REGEX`, `METHOD_ANNOTATION`, `PARAMETER_ANNOTATION` |
| `pattern` | What is matched: signature, regular expression or annotation name |
| `notation` | Signature notation for `METHOD_SIGNATURE`, for example `soot` |
| `roles` | Data flow roles with confidence: `SOURCE`, `SINK`, `SANITIZER`, `PROPAGATOR` |
| `cwes` | CWE ids with confidence. The CWE weight comes from the weakness categories file |

The match kind is always stated. Matching never guesses.

SRMs can also be written directly in this format as a JSON file (provider type `CAMS`), see
`CamsSrmFormatProvider` for an example.

## SRM providers

A provider implements `de.upb.ra.api.srm.SrmProvider` and translates one source format into the CAMS SRM format.
Most formats contain only one kind of SRM, so the provider sets the match kind for the whole format:

| Type | Source | Match kind |
|---|---|---|
| `SWAN` | SWAN JSON file (also the default SRMs) | `METHOD_SIGNATURE`, notation `soot` |
| `SECUCHECK` | Directory with SecuCheck FluentTQL specification jars | `METHOD_SIGNATURE`, notation `soot` |
| `SPRING_ANNOTATIONS` | Built in: `@ResponseBody` (sink, CWE-80) and `@RequestParam` (source, CWE-20) | `METHOD_ANNOTATION`, `PARAMETER_ANNOTATION` |
| `CAMS` | JSON file in the CAMS SRM format | as written in the file |

Providers also keep their own rules for skipping SRMs whose CWEs are not in the weakness categories
(`SrmLoadContext.isKnownCwe`).

## Matching and priority

SRM sources have a priority: first the custom sources in the order of the configuration, then the default SRMs,
then the Spring annotations.

* A call site gets the SRM of the first source that has a matching SRM.
* Each SRM is matched by the first matcher that supports it: first the front end's own matchers, then the generic
  matchers of the core (exact signature when the notations are the same, regular expression).
* If an SRM cannot be matched by the active front end (for example a Soot signature SRM with a Python front end),
  CAMS stops with an error instead of silently finding nothing.
* `additional_info.json` lists all SRMs of the run. For an id that is in more than one source, the last source wins
  (the same behaviour as earlier versions).

## Adding a new language or framework

1. Create a new module, for example `cams-frontend-python-xyz`, that depends only on `cams-api`.
2. Implement `CodeFrontend`, `ApplicationUnit` and `MethodFacts`.
3. If the SRMs for that language use a new notation or kind, either write them in the CAMS SRM format or add a
   provider, and if needed a `CallSiteMatcherFactory` in the front end.
4. Register the front end in `CliArgParser.createFrontend` and select it with `appConfiguration.frontend` in the
   configuration.

## Verification

The refactoring into modules was checked against the single module version (commit `95be759`) on all 87
configurations of the replication package. See the verification notes in the pull request or commit message.
