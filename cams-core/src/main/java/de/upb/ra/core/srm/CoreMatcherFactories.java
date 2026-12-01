package de.upb.ra.core.srm;

import de.upb.ra.api.frontend.CodeFrontend;
import de.upb.ra.api.match.CallSiteMatcherFactory;

import java.util.ArrayList;
import java.util.List;

/**
 * The call site matcher factories used for a front end: first the front end's own matchers,
 * then the generic matchers of the core.
 */
public final class CoreMatcherFactories {
    private CoreMatcherFactories() {
    }

    public static List<CallSiteMatcherFactory> forFrontend(CodeFrontend frontend) {
        List<CallSiteMatcherFactory> factories = new ArrayList<>(frontend.getAdditionalMatcherFactories());
        factories.add(new ExactSignatureMatcherFactory());
        factories.add(new RegexMatcherFactory());
        return factories;
    }
}
