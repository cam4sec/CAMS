package de.upb.ra.api.srm;

import java.util.Locale;

/**
 * How precisely an SRM names the API it stands for. SRM providers set it; SRMs without it are {@link #EXACT}.
 * A run can leave out SRMs of some precisions ({@code excludedSrmPrecisions} in the configuration).
 */
public enum SrmPrecision {
    /** A fully named API, for example {@code os.chmod} or a Java method signature. */
    EXACT,
    /** The module or object is named, the member is not, for example {@code subprocess.*}. */
    MEMBER_WILDCARD,
    /** The receiver is partly known, for example {@code *.objects.create} or a receiver regex from the rule. */
    PARTIAL_RECEIVER,
    /** Only the method name is known, for example {@code *.get}. It matches every call with that name. */
    NAME_ONLY,
    /** A built in function that the source rules flag only under extra conditions, for example {@code float}. */
    BUILTIN_CONDITIONAL,
    /**
     * An API that the source rules report only under extra conditions: other code around the call or constraints on
     * its arguments, for example {@code List.add} only when a {@code ProcessBuilder} follows.
     */
    CONDITIONAL;

    /**
     * @return the precision with this name (case does not matter), or null if there is none
     */
    public static SrmPrecision fromName(String name) {
        if (name == null) {
            return null;
        }
        for (SrmPrecision precision : values()) {
            if (precision.name().equals(name.trim().toUpperCase(Locale.ROOT))) {
                return precision;
            }
        }
        return null;
    }
}
