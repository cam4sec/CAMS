package de.upb.ra.frontend.facts;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import de.upb.ra.api.frontend.ApplicationUnit;
import de.upb.ra.api.frontend.CallSite;
import de.upb.ra.api.frontend.CodeFrontend;
import de.upb.ra.api.frontend.ImportFact;
import de.upb.ra.api.frontend.MethodFacts;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * A code front end that reads the program facts from a JSON file (the program facts contract). Front ends written in
 * other languages (for example the Python front end, written in Python) produce such a file.
 * <pre>
 * {
 *   "formatVersion": 1,
 *   "frontend": "python-ast",
 *   "signatureNotation": "python",
 *   "units": [ { "name": "app.views", "methods": [ {
 *       "id": "app.views:index", "displaySignature": "app.views:index(request)", "firstSourceLine": 12,
 *       "methodAnnotations": [], "parameterAnnotations": [],
 *       "callSites": [ { "target": "subprocess.run", "line": 14 } ],
 *       "imports":   [ { "name": "subprocess", "line": 3 } ] } ] } ]
 * }
 * </pre>
 */
public class FactsFileFrontend implements CodeFrontend {
    public static final int SUPPORTED_FORMAT_VERSION = 1;

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record FactsFile(int formatVersion, String frontend, String signatureNotation, List<String> warnings, List<Unit> units) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Unit(String name, List<Method> methods) implements ApplicationUnit {
        @Override
        public String getName() {
            return name;
        }

        @Override
        public List<Method> getMethods() {
            return methods == null ? List.of() : methods;
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Method(String id, String displaySignature, Integer firstSourceLine, List<String> methodAnnotations,
                         List<String> parameterAnnotations, List<Call> callSites, List<Import> imports) implements MethodFacts {
        @Override
        public String getMethodId() {
            return id;
        }

        @Override
        public String getDisplaySignature() {
            return displaySignature == null ? id : displaySignature;
        }

        @Override
        public List<String> getMethodAnnotations() {
            return methodAnnotations == null ? List.of() : methodAnnotations;
        }

        @Override
        public List<String> getParameterAnnotations() {
            return parameterAnnotations == null ? List.of() : parameterAnnotations;
        }

        @Override
        public List<CallSite> getCallSites() {
            List<CallSite> result = new ArrayList<>();
            if (callSites != null) {
                for (Call c : callSites) {
                    result.add(new CallSite(c.target(), c.line() == null ? -1 : c.line()));
                }
            }
            return result;
        }

        @Override
        public List<ImportFact> getImports() {
            List<ImportFact> result = new ArrayList<>();
            if (imports != null) {
                for (Import i : imports) {
                    result.add(new ImportFact(i.name(), i.line() == null ? -1 : i.line()));
                }
            }
            return result;
        }

        @Override
        public int getFirstSourceLine() {
            return firstSourceLine == null ? -1 : firstSourceLine;
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Call(String target, Integer line) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Import(String name, Integer line) {
    }

    private final String name;
    private final FactsFile facts;

    public FactsFileFrontend(String name, FactsFile facts) {
        this.name = name;
        this.facts = facts;
    }

    /**
     * Reads a program facts file.
     */
    public static FactsFileFrontend read(String frontendName, File factsFile) throws IOException {
        FactsFile facts = new ObjectMapper()
                .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false)
                .readValue(factsFile, FactsFile.class);
        if (facts.formatVersion() != SUPPORTED_FORMAT_VERSION) {
            throw new IOException("Unsupported program facts format version " + facts.formatVersion() + " in " + factsFile);
        }
        if (facts.signatureNotation() == null) {
            throw new IOException("The program facts file has no signatureNotation: " + factsFile);
        }
        return new FactsFileFrontend(frontendName, facts);
    }

    @Override
    public String getName() {
        return name;
    }

    @Override
    public String getSignatureNotation() {
        return facts.signatureNotation();
    }

    @Override
    public List<Unit> getApplicationUnits() {
        return facts.units() == null ? List.of() : facts.units();
    }

    public List<String> getWarnings() {
        return facts.warnings() == null ? List.of() : facts.warnings();
    }
}
