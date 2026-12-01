package de.upb.ra.core.srm;

import de.upb.ra.api.frontend.CallSite;
import de.upb.ra.api.match.CallSiteMatcher;
import de.upb.ra.api.match.CallSiteMatcherFactory;
import de.upb.ra.api.srm.MatchKind;
import de.upb.ra.api.srm.SrmDefinition;

import java.util.HashMap;
import java.util.List;
import java.util.Objects;

import lombok.val;

/**
 * Generic matcher for {@link MatchKind#METHOD_SIGNATURE} SRMs: exact string comparison of the call site target
 * with the signature. Only used when the SRM is written in the same notation as the front end.
 */
public class ExactSignatureMatcherFactory implements CallSiteMatcherFactory {
    @Override
    public boolean supports(SrmDefinition definition, String frontendNotation) {
        return definition.getMatchKind() == MatchKind.METHOD_SIGNATURE
                && Objects.equals(definition.getNotation(), frontendNotation);
    }

    @Override
    public CallSiteMatcher create(List<SrmDefinition> definitions) {
        val bySignature = new HashMap<String, SrmDefinition>();
        for (val definition : definitions) {
            bySignature.putIfAbsent(definition.getPattern(), definition);
        }
        return (CallSite callSite) -> bySignature.get(callSite.targetId());
    }
}
