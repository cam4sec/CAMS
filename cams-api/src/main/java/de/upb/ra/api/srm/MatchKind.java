package de.upb.ra.api.srm;

/**
 * How an SRM is matched against the code. Every SRM in the CAMS SRM format states its kind,
 * so matching never has to guess.
 */
public enum MatchKind {
    /**
     * Exact method signature in a given notation (see {@link SrmDefinition#getNotation()}), matched against call sites.
     */
    METHOD_SIGNATURE(true),
    /**
     * Java regular expression, matched against the full target id of call sites.
     */
    REGEX(true),
    /**
     * Fully qualified annotation (or decorator) name on the method itself. Counted once per method.
     */
    METHOD_ANNOTATION(false),
    /**
     * Fully qualified annotation name on a parameter. Counted once for every annotated parameter.
     */
    PARAMETER_ANNOTATION(false),
    /**
     * Imported module or name, for example {@code Crypto.Cipher}. Matches an import of the name itself or of anything
     * below it ({@code Crypto.Cipher.AES}). Counted once for every matching import, in the method that contains the
     * import (module level imports belong to the module level code).
     */
    IMPORT(false);

    private final boolean callSiteKind;

    MatchKind(boolean callSiteKind) {
        this.callSiteKind = callSiteKind;
    }

    /**
     * True if SRMs of this kind are matched against call sites.
     */
    public boolean isCallSiteKind() {
        return callSiteKind;
    }
}
