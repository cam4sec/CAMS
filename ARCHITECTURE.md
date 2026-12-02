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
| `cams-frontend-javaast` | Code front ends for Java source code: `java-ast` (javac's desugared syntax trees, same facts as `java-soot`, no compiled classes needed) and `java-ast-light` (only parses the sources, fast, not exact) | `cams-api`, the JDK's `jdk.compiler` |
| `cams-frontend-facts` | Generic code front end that reads program facts from a JSON file | `cams-api`, Jackson |
| `cams-frontend-python` | Code front end for Python source code (`python-ast`): ships a Python script that uses Python's own `ast` module | `cams-api`, `cams-frontend-facts` |
| `cams-srm-providers` | SRM providers: `SWAN`, `SECUCHECK`, `SPRING_ANNOTATIONS`, `CAMS`, `SRM_COLLECTION`; the default SRM files | `cams-api`, SRM catalog and SecuCheck libraries |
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
| `matchKind` | How it is matched: `METHOD_SIGNATURE`, `REGEX`, `METHOD_ANNOTATION`, `PARAMETER_ANNOTATION`, `IMPORT` |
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
| `SRM_COLLECTION` | `cams_srms.json` made by `../srm-collector` (Python or Java); needs `language`, e.g. `python` | `call`: `METHOD_SIGNATURE` (notation = language, or the field `notation`, e.g. `soot`; a bare Python name that is not a built in: `REGEX` name or `*.name`), `call_pattern`: `REGEX` (leading `*` = any receiver, other `*` = one name), `call_regex`: `REGEX` (field `regex`), `import`: `IMPORT`; fields `precision` and `roles` are required |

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

## SRM precision

Every SRM has a precision (`SrmPrecision`). The `SRM_COLLECTION` provider reads it from the file; the other providers (SWAN, SecuCheck, Spring annotations, CAMS) give `EXACT`.

| Precision | Meaning | Example |
|---|---|---|
| `EXACT` | fully named API | `os.chmod`, any Soot signature |
| `MEMBER_WILDCARD` | module or object named, member not | `subprocess.*` |
| `PARTIAL_RECEIVER` | receiver partly known | `*.objects.create` |
| `NAME_ONLY` | only the method name is known | `*.get` |
| `BUILTIN_CONDITIONAL` | built in that the rules flag only under extra conditions | `float` |
| `CONDITIONAL` | API that the rules report only under extra conditions (other code around it, constraints on its arguments) | `List.add` only before a `ProcessBuilder` |

`securityAssessmentConfig.excludedSrmPrecisions` (default empty) leaves out the SRMs with these precisions. They
are listed in `additional_info.json` under `excludedSrms` (only written when something was left out).

The precision is set by `../srm-collector`, which also fills in Semgrep placeholders from the rule itself
(`*.get` from `$G.get(...)` with `$G = globals()` becomes `globals().get`). See `../srm-collector/README.md`.

## WiSeM options

* `securityAssessmentConfig.useRoleWeights` (default `true`): `true` gives the TOSEM formula
  WiSeM(A) = sum f(SRM) x W_c(SRM) x W_t(SRM). `false` leaves the role weight out:
  WiSeM(A) = sum f(SRM) x W_c(SRM). Use `false` for SRMs without data flow roles, such as the Python SRMs.
  `roleRanks` is ignored when it is `false`.
* `securityAssessmentConfig.multiCweCategory` (default `FIRST`): the weakness category of an SRM with several CWEs.
  The weight is always the highest CWE weight. `FIRST` (TOSEM implementation) counts the SRM in the category of the
  first CWE; `HIGHEST_WEIGHT` counts it in the category of the CWE with the highest weight (ties: CWE name).

## Java source front end (`java-ast`)

The front end runs the Java compiler (javac) of the JDK that runs CAMS in memory: it parses the sources, runs the
annotation processors (for example Lombok), attributes and desugars them (inner classes, lambdas, enhanced for loops,
autoboxing, string and enum switches, try with resources, generics erasure, bridge methods). No class files are
written. `BytecodeEmulator` then walks the desugared trees the way javac's code generator does and records the calls,
jumps and line numbers in a `CodeModel`, so that it gets the same facts that `java-soot` reads from the class files:

* the same methods (including `<clinit>`, lambda methods, bridge methods, enum and record methods);
* every call as often as it is in the bytecode (field initializers in every constructor, finally blocks at every exit,
  no calls in code that javac leaves out), with the target resolved like Soot resolves a method reference (classes
  of the application and the JDK are complete, classes from library jars are phantom);
* the line of every call as Soot gives it (Soot walks the code along the jumps and takes the last line it passed);
* the annotations of methods and parameters (retention CLASS and RUNTIME).

Configuration (`appConfiguration`): `frontend: "java-ast"`, `sourcePaths` (source folders, glob patterns allowed),
`sourceExcludes` (optional, files to leave out, relative to a source folder), `classPath` (library jars, glob
patterns allowed) and `annotationProcessorPath` (optional, for example the Lombok jar). `appClassPath` is not needed.

The facts equal the facts of `java-soot` when the class files given to Soot were compiled from the same sources by
the javac of the same JDK version (JDK 17 for WebGoat and ofbiz) with debug information (`-g`, the default of Maven
and Gradle). Two differences remain: the classes come sorted by name (Soot gives them in the order of the file
system), and in a few rare cases Soot's own Jimple clean up changes a line number or replaces a call (a call on a
variable that is always `null`; a call whose result is copied once into another variable). On WebGoat and ofbiz this
changes no CAMS result.

The front end uses javac's internal API. The runnable jar opens it with `Add-Exports` in its manifest
(`java -jar` works as before). When CAMS is started with `java -cp`, add
`--add-exports jdk.compiler/com.sun.tools.javac.<pkg>=ALL-UNNAMED` for `api`, `code`, `comp`, `jvm`, `main`, `tree`
and `util`.

## Light Java source front end (`java-ast-light`)

`JavaLightFrontend` only parses the sources (javac's public parser API): no type checking, no library jars, no
annotation processors and no compiled classes. It guesses the class of a call from what the source shows (the
declared type of a local variable, parameter or field, a static call on a type name, a constructor call, a cast, a
string literal, a method of the same class); type names are resolved with the imports and the classes of the
application. A call target is written as `pkg.Class.name/argumentCount`, or `*.name/argumentCount` when the class
is unknown (notation `java-light`). The front end brings its own matcher for SRMs in Soot notation: a call with a
known class matches an SRM of that class, a call with an unknown class matches the first SRM with the same method
name and number of arguments.

It is much faster than `java-soot` and `java-ast`, but not exact: methods made by the compiler or by Lombok are
missing, calls in lambdas belong to the enclosing method, inherited and chained calls have no class, implicit calls
(autoboxing, enhanced for loops, string concatenation) are missing, and a finally block counts once. Configuration:
`frontend: "java-ast-light"` and `sourcePaths` (and optional `sourceExcludes`).

## Python front end (`python-ast`)

`cams_python_frontend.py` (standard library only) reads every `.py` file below `appClassPath` with Python's `ast`
module and writes the program facts to `program_facts.json` in the output directory. It needs `python3`
(or the interpreter in the environment variable `CAMS_PYTHON`).

* Method ids: `module:qualified.name`, for example `app.views:UserView.get`. Code at module level is
  `module:<module>`, code in a class body `module:Cls.<class>`.
* Call targets use the notation of the Python SRMs: imports and aliases are resolved (`sp.run` with
  `import subprocess as sp` is `subprocess.run`), `()` marks the result of a call (`sqlite3.connect().execute`),
  simple local variables and `self` attributes set in the class are followed, built in functions keep their name
  (`eval`), and anything that cannot be resolved keeps its text (`cursor.execute`).
* Imports are reported per method (module level imports belong to `<module>`), so `IMPORT` SRMs can match.

Weakness categories for Python: `weakness-categories/python/` (the CWE weights are computed once with
`cams-weights-computations`, see the README there).

## Adding a new language or framework

1. Create a new module, for example `cams-frontend-javascript-xyz`, that depends only on `cams-api`
   (and `cams-frontend-facts` if the extraction is written in another language and writes a program facts file).
2. Implement `CodeFrontend`, `ApplicationUnit` and `MethodFacts`, or write a program facts JSON file.
3. If the SRMs for that language use a new notation or kind, either write them in the CAMS SRM format or add a
   provider, and if needed a `CallSiteMatcherFactory` in the front end.
4. Register the front end in `CliArgParser.createFrontend` and select it with `appConfiguration.frontend` in the
   configuration.

## Verification

The refactoring into modules was checked against the single module version (commit `95be759`) on all 87
configurations of the replication package. See the verification notes in the pull request or commit message.
