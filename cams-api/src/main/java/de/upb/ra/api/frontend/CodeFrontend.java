package de.upb.ra.api.frontend;

import de.upb.ra.api.match.CallSiteMatcherFactory;

import java.util.List;

/**
 * A code front end reads a program written in some language with some analysis framework
 * (for example Java with Soot) and gives CAMS the facts it needs: application units, methods,
 * call sites, annotations and line numbers.
 * <p>
 * The CAMS core only talks to this interface, so it does not depend on any language or framework.
 */
public interface CodeFrontend {
    /**
     * Short unique name of the front end, for example {@code java-soot}.
     */
    String getName();

    /**
     * Notation of method ids and call site targets produced by this front end, for example {@code soot}
     * ({@code pkg.Class: returnType name(paramType,paramType)}). An SRM of kind
     * {@link de.upb.ra.api.srm.MatchKind#METHOD_SIGNATURE} can only be matched by exact comparison
     * when its notation is the same as this notation.
     */
    String getSignatureNotation();

    /**
     * All application units (for Java: classes) in a stable order.
     */
    List<? extends ApplicationUnit> getApplicationUnits();

    /**
     * Matchers that only this front end understands, for example a matcher that compares SRMs written in
     * another signature notation. They are tried before the generic matchers of the core.
     */
    default List<CallSiteMatcherFactory> getAdditionalMatcherFactories() {
        return List.of();
    }
}
