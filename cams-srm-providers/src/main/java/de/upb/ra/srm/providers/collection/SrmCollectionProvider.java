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
 * SRMs from an SRM collection file (type {@code SRM_COLLECTION}), such as {@code srms_all.json}: SRMs collected
 * from CodeQL, Semgrep and Bandit for several languages. The {@code language} of the source selects the language
 * (for example {@code python}).
 * <p>
 * Every entry is translated by fixed rules, nothing is guessed:
 * <ul>
 *     <li>{@code call}: {@link MatchKind#METHOD_SIGNATURE} in the notation of the language (exact comparison).
 *     A name without a dot that is not a built in function of the language (for example {@code url_for}) was written
 *     by the source tool without its module; it becomes a {@link MatchKind#REGEX} that matches the name alone or any
 *     qualified name ending with it ({@code flask.url_for}).</li>
 *     <li>{@code call_pattern}: {@link MatchKind#REGEX}. A {@code *} at the start means any receiver (one or more
 *     name parts, calls included); any other {@code *} means exactly one name part. Everything else is literal.</li>
 *     <li>{@code call_regex}: {@link MatchKind#REGEX} with the regex of the entry (field {@code regex}), written by
 *     the SRM refiner ({@code tools/srm-refiner}).</li>
 *     <li>{@code import}: {@link MatchKind#IMPORT}.</li>
 * </ul>
 * Precision: the {@code precision} field of the entry (written by the SRM refiner). Without it, it is computed from
 * the API by the same fixed rules: {@code *.name} is NAME_ONLY, {@code *.a.name} PARTIAL_RECEIVER, any other
 * {@code *} MEMBER_WILDCARD, a Python built in that is only found in Semgrep taint sinks or in patterns with more
 * than the bare call BUILTIN_CONDITIONAL, everything else EXACT. The refiner is more precise for built ins because
 * it reads the rules; prefer its output.
 * Roles: the file has no role field. An SRM gets the role SINK only when the evidence says so explicitly (Semgrep
 * sink pattern or CodeQL sink model); otherwise it has no role. Use it with {@code useRoleWeights: false}.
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
            SrmDefinition definition = "call_regex".equals(kind)
                    ? regexDefinition(api, srm.path("regex").asText(null))
                    : toDefinition(api, kind, language);
            if (definition == null) {
                throw new SrmLoadException("Unknown SRM kind '" + kind + "' (or call_regex without regex) for " + api
                        + " in " + source.location());
            }

            String precisionName = srm.path("precision").asText(null);
            SrmPrecision precision = precisionName == null ? computePrecision(api, kind, language, srm)
                    : SrmPrecision.fromName(precisionName);
            if (precision == null) {
                throw new SrmLoadException("Unknown precision '" + precisionName + "' for " + api + " in " + source.location());
            }
            definition.setPrecision(precision);

            if (isExplicitSink(srm)) {
                definition.addRole(new ScoredRole(SrmRole.SINK, 1.0));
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

    /**
     * Precision of an entry without a {@code precision} field (same rules as the SRM refiner, see class comment).
     */
    static SrmPrecision computePrecision(String api, String kind, String language, JsonNode srm) {
        if ("import".equals(kind)) {
            return SrmPrecision.EXACT;
        }
        if ("call_regex".equals(kind)) {
            return api.startsWith("{re:") ? SrmPrecision.PARTIAL_RECEIVER : SrmPrecision.MEMBER_WILDCARD;
        }
        if (!api.contains("*")) {
            if ("call".equals(kind) && isBuiltin(api, language) && !flaggedAlone(api, srm)) {
                return SrmPrecision.BUILTIN_CONDITIONAL;
            }
            return SrmPrecision.EXACT;
        }
        if (api.startsWith("*.")) {
            return api.substring(2).matches("[A-Za-z_][A-Za-z0-9_]*") ? SrmPrecision.NAME_ONLY : SrmPrecision.PARTIAL_RECEIVER;
        }
        return api.startsWith("*") ? SrmPrecision.NAME_ONLY : SrmPrecision.MEMBER_WILDCARD;
    }

    /**
     * True if some evidence flags the bare call: Bandit, CodeQL, or a Semgrep positive pattern that is just
     * {@code name(...)}.
     */
    private static boolean flaggedAlone(String api, JsonNode srm) {
        for (JsonNode evidence : srm.path("evidence")) {
            String source = evidence.path("source").asText();
            if ("bandit".equals(source) || "codeql".equals(source)) {
                return true;
            }
            if ("semgrep".equals(source) && evidence.path("how_found").asText().contains("positive pattern")
                    && (api + "(...)").equals(evidence.path("pattern").asText().trim())) {
                return true;
            }
        }
        return false;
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

    /**
     * True if a Semgrep rule lists the SRM in its sink patterns or a CodeQL model lists it as a sink.
     */
    private static boolean isExplicitSink(JsonNode srm) {
        for (JsonNode evidence : srm.path("evidence")) {
            if ("semgrep".equals(evidence.path("source").asText())
                    && evidence.path("how_found").asText().contains("sink pattern")) {
                return true;
            }
            if (evidence.path("codeql_model").has("sink_kind")) {
                return true;
            }
        }
        return false;
    }
}
