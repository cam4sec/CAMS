# CAMS: Criticality Assessment Model for Security

CAMS computes how security critical every method of a program is, using the WiSeM code metric and a
hierarchical assessment model (Security Criticality Indicator Score, SCIS).

The implementation is split into Maven modules so that the core does not depend on any language or
analysis framework. See [ARCHITECTURE.md](ARCHITECTURE.md).

## Build

```
mvn package
```

The runnable jar is `cams-cli/target/cams-1.0-SNAPSHOT-jar-with-dependencies.jar`.

## Run

```
java -jar cams-cli/target/cams-1.0-SNAPSHOT-jar-with-dependencies.jar -c config.yml
```

See `config_template.yml` for all options.
