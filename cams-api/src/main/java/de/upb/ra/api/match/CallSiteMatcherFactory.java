package de.upb.ra.api.match;

import de.upb.ra.api.srm.SrmDefinition;

import java.util.List;

/**
 * Creates call site matchers for the SRM definitions it supports. The core has generic factories
 * (exact signature, regular expression); a front end can add its own.
 */
public interface CallSiteMatcherFactory {
    /**
     * @param definition       an SRM definition with a call site match kind
     * @param frontendNotation signature notation of the active front end
     * @return true if this factory can match the definition with the active front end
     */
    boolean supports(SrmDefinition definition, String frontendNotation);

    /**
     * @param definitions supported definitions of one SRM source, in source order
     */
    CallSiteMatcher create(List<SrmDefinition> definitions);
}
