package de.upb.ra.api.match;

import de.upb.ra.api.frontend.CallSite;
import de.upb.ra.api.srm.SrmDefinition;

/**
 * Matches call sites against a fixed set of SRM definitions.
 */
public interface CallSiteMatcher {
    /**
     * @return the matching SRM definition, or null if no SRM matches
     */
    SrmDefinition match(CallSite callSite);
}
