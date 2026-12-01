package de.upb.ra.srm.providers.collection;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import de.upb.ra.api.srm.MatchKind;
import de.upb.ra.api.srm.ScoredCwe;
import de.upb.ra.api.srm.ScoredRole;
import de.upb.ra.api.srm.SrmDefinition;
import de.upb.ra.api.srm.SrmLoadContext;
import de.upb.ra.api.srm.SrmLoadException;
import de.upb.ra.api.srm.SrmPrecision;
import de.upb.ra.api.srm.SrmProvider;
import de.upb.ra.api.srm.SrmRole;
import de.upb.ra.api.srm.SrmSourceSpec;

import java.io.File;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * SRMs from an SRM collection file (type {@code SRM_COLLECTION}): the {@code cams_srms.json} files made by
 * {@code srm-collector} (Python: CodeQL, Semgrep, Bandit; Java: CodeQL, Semgrep, Find Security Bugs, SpotBugs,
 * SonarQube). The {@code language} of the source selects the language (for example {@code python}).
 * <p>
 * Every entry is translated by fixed rules, nothing is guessed:
 * <ul>
 *     <li>{@code call}: {@link MatchKind#METHOD_SIGNATURE} in the notation of the language (exact comparison).
 *     A name without a dot that is not a built in function of the language (for example {@code url_for}) was written
 *     by the source tool without its module; it becomes a {@link MatchKind#REGEX} that matches the name alone or any
 *     qualified name ending with it ({@code flask.url_for}).</li>
 *     <li>{@code call_pattern}: {@link MatchKind#REGEX}. A {@code *} at the start means any receiver (one or more
 *     name parts, calls included); any other {@code *} means exactly one name part. Everything else is literal.</li>
 *     <li>{@code call_regex}: {@link MatchKind#REGEX} with the regex of the entry (field {@code regex}).</li>
 *     <li>{@code import}: {@link MatchKind#IMPORT}.</li>
 *     <li>{@code call} with a field {@code notation} (Java SRM collector): {@link MatchKind#METHOD_SIGNATURE} with the
 *     field {@code signature} in that notation, for example {@code soot}.</li>
 * </ul>
 * Precision: the field {@code precision} of the entry.
 * <p>
 * Roles: the field {@code roles} of the entry (the collectors write SINK only when the evidence says so explicitly).
 * <p>
 * CWEs: all CWEs of the entry with confidence 1, except CWEs that are not in the weakness categories. An entry
 * without any known CWE is skipped.
 */
public class SrmCollectionProvider implements SrmProvider {
    public static final String TYPE = "SRM_COLLECTION";

    /**
     * Built in functions of Python 3 (the names that need no import).
     */
    static final Set<String> PYTHON_BUILTINS = Set.of(
            "abs", "aiter", "all", "anext", "any", "ascii", "bin", "bool", "breakpoint", "bytearray", "bytes",
            "callable", "chr", "classmethod", "compile", "complex", "delattr", "dict", "dir", "divmod", "enumerate",
            "eval", "exec", "filter", "float", "format", "frozenset", "getattr", "globals", "hasattr", "hash", "help",
            "hex", "id", "input", "int", "isinstance", "issubclass", "iter", "len", "list", "locals", "map", "max",
            "memoryview", "min", "next", "object", "oct", "open", "ord", "pow", "print", "property", "range", "repr",
            "reversed", "round", "set", "setattr", "slice", "sorted", "staticmethod", "str", "sum", "super", "tuple",
            "type", "vars", "zip", "__import__");

    @Override
    public String getType() {
        return TYPE;
    }

    @Override
    public LinkedHashMap<String, SrmDefinition> load(SrmSourceSpec source, SrmLoadContext context) throws SrmLoadException {
        if (source.language() == null) {
            throw new SrmLoadException("An SRM_COLLECTION source needs a language, for example 'language: python': " + source.location());
        }
        String language = source.language().toLowerCase(Locale.ROOT);

        JsonNode root;
        try {
            root = new ObjectMapper().readTree(new File(source.location()));
        } catch (IOException e) {
            throw new SrmLoadException("Failed to read the SRM collection " + source.location() + ": " + e.getMessage(), e);
        }

        LinkedHashMap<String, SrmDefinition> result = new LinkedHashMap<>();
        for (JsonNode srm : root.path("srms")) {
            if (!language.equals(srm.path("language").asText().toLowerCase(Locale.ROOT))) {
                continue;
            }

            String api = srm.path("api").asText();
            String kind = srm.path("kind").asText();
            String notation = srm.path("notation").asText(null);
            SrmDefinition definition;
            if ("call_regex".equals(kind)) {
                definition = regexDefinition(api, srm.path("regex").asText(null));
            } else if ("call".equals(kind) && notation != null) {
                // an exact signature in the notation of a front end, for example soot (Java SRM collector)
                definition = SrmDefinition.methodSignature(srm.path("signature").asText(api), notation);
            } else {
                definition = toDefinition(api, kind, language);
            }
            if (definition == null) {
                throw new SrmLoadException("Unknown SRM kind '" + kind + "' (or call_regex without regex) for " + api
                        + " in " + source.location());
            }

            String precisionName = srm.path("precision").asText(null);
            SrmPrecision precision = SrmPrecision.fromName(precisionName);
            if (precision == null) {
                throw new SrmLoadException("Unknown precision '" + precisionName + "' for " + api + " in " + source.location());
            }
            definition.setPrecision(precision);

            if (!srm.has("roles")) {
                throw new SrmLoadException("No roles field for " + api + " in " + source.location()
                        + " (make the file with srm-collector)");
            }
            for (JsonNode role : srm.path("roles")) {
                SrmRole srmRole;
                try {
                    srmRole = SrmRole.valueOf(role.asText().toUpperCase(Locale.ROOT));
                } catch (IllegalArgumentException e) {
                    throw new SrmLoadException("Unknown role '" + role.asText() + "' for " + api + " in " + source.location());
                }
                definition.addRole(new ScoredRole(srmRole, 1.0));
            }

            for (JsonNode cwe : srm.path("cwes")) {
                String id = cwe.path("id").asText();
                if (context.isKnownCwe(id)) {
                    definition.addCwe(new ScoredCwe(id, 1.0));
                }
            }

            if (definition.getCwes().isEmpty()) {
                continue;
            }

            result.put(definition.getId(), definition);
        }

        return result;
    }

    /**
     * Translates one entry into the CAMS SRM format (without roles and CWEs).
     */
    static SrmDefinition toDefinition(String api, String kind, String language) {
        switch (kind) {
            case "call":
                if (!api.contains(".") && !isBuiltin(api, language)) {
                    // name written without its module: the name itself or any qualified name ending with it
                    return new SrmDefinition(api, MatchKind.REGEX, "(?:.+\\.)?" + Pattern.quote(api), null);
                }
                return SrmDefinition.methodSignature(api, language);
            case "call_pattern":
                return new SrmDefinition(api, MatchKind.REGEX, wildcardToRegex(api), null);
            case "import":
                return new SrmDefinition(api, MatchKind.IMPORT, api, null);
            default:
                return null;
        }
    }

    private static SrmDefinition regexDefinition(String api, String regex) {
        if (regex == null || regex.isEmpty()) {
            return null;
        }
        return new SrmDefinition(api, MatchKind.REGEX, regex, null);
    }

    private static boolean isBuiltin(String name, String language) {
        return "python".equals(language) && PYTHON_BUILTINS.contains(name);
    }

    /**
     * {@code *} at the start: any receiver (one or more name parts, calls included). Any other {@code *}: exactly one
     * name part. All other characters are literal.
     */
    static String wildcardToRegex(String pattern) {
        StringBuilder regex = new StringBuilder();
        for (int i = 0; i < pattern.length(); i++) {
            char c = pattern.charAt(i);
            if (c == '*') {
                regex.append(i == 0 ? ".+" : "[^.()]+");
            } else {
                regex.append(Pattern.quote(String.valueOf(c)));
            }
        }
        return regex.toString();
    }
}
