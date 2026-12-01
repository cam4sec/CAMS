package de.upb.ra.core.srm;

import de.upb.ra.api.frontend.CallSite;
import de.upb.ra.api.match.CallSiteMatcher;
import de.upb.ra.api.match.CallSiteMatcherFactory;
import de.upb.ra.api.srm.MatchKind;
import de.upb.ra.api.srm.SrmDefinition;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Generic matcher for {@link MatchKind#REGEX} SRMs: the regular expression must match the whole call site target.
 * The first matching SRM (in source order) wins.
 */
public class RegexMatcherFactory implements CallSiteMatcherFactory {
    @Override
    public boolean supports(SrmDefinition definition, String frontendNotation) {
        return definition.getMatchKind() == MatchKind.REGEX;
    }

    @Override
    public CallSiteMatcher create(List<SrmDefinition> definitions) {
        record Compiled(Pattern pattern, SrmDefinition definition) {
        }

        List<Compiled> compiled = new ArrayList<>();
        for (SrmDefinition definition : definitions) {
            compiled.add(new Compiled(Pattern.compile(definition.getPattern()), definition));
        }

        return (CallSite callSite) -> {
            for (Compiled c : compiled) {
                if (c.pattern().matcher(callSite.targetId()).matches()) {
                    return c.definition();
                }
            }
            return null;
        };
    }
}
