package de.upb.ra.api.srm;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

/**
 * One SRM in the CAMS SRM format. This is the only SRM format the CAMS core understands;
 * every {@link SrmProvider} translates its own format into it.
 * <p>
 * Roles and CWEs keep the order in which they were added. The core relies on this order to build its
 * internal data in exactly the same way for every run.
 */
public final class SrmDefinition {
    private final String id;
    private final MatchKind matchKind;
    private final String pattern;
    private final String notation;
    private final Set<ScoredRole> roles = new LinkedHashSet<>();
    private final Set<ScoredCwe> cwes = new LinkedHashSet<>();
    private SrmPrecision precision = SrmPrecision.EXACT;

    /**
     * @param id        id of the SRM as it appears in the output files (for signatures this is the signature itself,
     *                  for annotations a short name such as {@code @ResponseBody})
     * @param matchKind how the SRM is matched
     * @param pattern   what is matched: the signature, the regular expression or the annotation name
     * @param notation  signature notation for {@link MatchKind#METHOD_SIGNATURE}, for example {@code soot}; may be null for other kinds
     */
    public SrmDefinition(String id, MatchKind matchKind, String pattern, String notation) {
        this.id = Objects.requireNonNull(id, "id");
        this.matchKind = Objects.requireNonNull(matchKind, "matchKind");
        this.pattern = Objects.requireNonNull(pattern, "pattern");
        this.notation = notation;
    }

    /**
     * An SRM matched by exact method signature. The signature is also the id.
     */
    public static SrmDefinition methodSignature(String signature, String notation) {
        return new SrmDefinition(signature, MatchKind.METHOD_SIGNATURE, signature, notation);
    }

    public String getId() {
        return id;
    }

    public MatchKind getMatchKind() {
        return matchKind;
    }

    public String getPattern() {
        return pattern;
    }

    public String getNotation() {
        return notation;
    }

    /**
     * Roles in the order they were added (a role that is already present is not added again).
     */
    public Set<ScoredRole> getRoles() {
        return Collections.unmodifiableSet(roles);
    }

    /**
     * CWEs in the order they were added (a CWE that is already present is not added again).
     */
    public Set<ScoredCwe> getCwes() {
        return Collections.unmodifiableSet(cwes);
    }

    /**
     * How precisely this SRM names its API; {@link SrmPrecision#EXACT} unless the provider says otherwise.
     */
    public SrmPrecision getPrecision() {
        return precision;
    }

    public SrmDefinition setPrecision(SrmPrecision precision) {
        this.precision = Objects.requireNonNull(precision, "precision");
        return this;
    }

    public SrmDefinition addRole(ScoredRole role) {
        roles.add(Objects.requireNonNull(role, "role"));
        return this;
    }

    public SrmDefinition addCwe(ScoredCwe cwe) {
        cwes.add(Objects.requireNonNull(cwe, "cwe"));
        return this;
    }

    @Override
    public String toString() {
        return "SrmDefinition{" + matchKind + " " + id + (notation == null ? "" : " [" + notation + "]") + "}";
    }
}
