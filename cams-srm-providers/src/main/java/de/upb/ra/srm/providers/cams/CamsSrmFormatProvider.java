package de.upb.ra.srm.providers.cams;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import de.upb.ra.api.srm.MatchKind;
import de.upb.ra.api.srm.ScoredCwe;
import de.upb.ra.api.srm.ScoredRole;
import de.upb.ra.api.srm.SrmDefinition;
import de.upb.ra.api.srm.SrmLoadContext;
import de.upb.ra.api.srm.SrmLoadException;
import de.upb.ra.api.srm.SrmProvider;
import de.upb.ra.api.srm.SrmRole;
import de.upb.ra.api.srm.SrmSourceSpec;

import java.io.File;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;

/**
 * SRMs written directly in the CAMS SRM format (type {@code CAMS}): a JSON list of entries such as
 * <pre>
 * [
 *   {
 *     "id": "java.sql.Statement: java.sql.ResultSet executeQuery(java.lang.String)",
 *     "matchKind": "METHOD_SIGNATURE",
 *     "pattern": "java.sql.Statement: java.sql.ResultSet executeQuery(java.lang.String)",
 *     "notation": "soot",
 *     "roles": [ { "role": "SINK", "confidence": 1.0 } ],
 *     "cwes":  [ { "cwe": "CWE-89", "confidence": 1.0 } ]
 *   }
 * ]
 * </pre>
 * {@code id} and {@code notation} are optional (the id defaults to the pattern). CWEs that are not part of the
 * weakness categories are dropped; an entry without roles or without any known CWE is skipped.
 */
public class CamsSrmFormatProvider implements SrmProvider {
    public static final String TYPE = "CAMS";

    /**
     * One entry of the JSON file.
     */
    public record Entry(String id, MatchKind matchKind, String pattern, String notation, List<Role> roles, List<Cwe> cwes) {
    }

    public record Role(SrmRole role, double confidence) {
    }

    public record Cwe(String cwe, double confidence) {
    }

    @Override
    public String getType() {
        return TYPE;
    }

    @Override
    public LinkedHashMap<String, SrmDefinition> load(SrmSourceSpec source, SrmLoadContext context) throws SrmLoadException {
        List<Entry> entries;
        try {
            entries = new ObjectMapper().readValue(new File(source.location()), new TypeReference<List<Entry>>() {
            });
        } catch (IOException e) {
            throw new SrmLoadException("Failed to read the CAMS SRM file " + source.location() + ": " + e.getMessage(), e);
        }

        LinkedHashMap<String, SrmDefinition> result = new LinkedHashMap<>();
        for (Entry entry : entries) {
            if (entry.matchKind() == null || entry.pattern() == null) {
                throw new SrmLoadException("Every CAMS SRM needs a matchKind and a pattern: " + entry);
            }

            String id = entry.id() != null ? entry.id() : entry.pattern();
            SrmDefinition definition = new SrmDefinition(id, entry.matchKind(), entry.pattern(), entry.notation());

            if (entry.roles() != null) {
                entry.roles().forEach(r -> definition.addRole(new ScoredRole(r.role(), r.confidence())));
            }
            if (entry.cwes() != null) {
                entry.cwes().stream()
                        .filter(c -> context.isKnownCwe(c.cwe()))
                        .forEach(c -> definition.addCwe(new ScoredCwe(c.cwe(), c.confidence())));
            }

            if (definition.getRoles().isEmpty() || definition.getCwes().isEmpty()) {
                continue;
            }

            result.put(id, definition);
        }

        return result;
    }
}
