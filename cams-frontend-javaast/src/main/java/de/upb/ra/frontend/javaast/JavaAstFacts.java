package de.upb.ra.frontend.javaast;

import de.upb.ra.api.frontend.ApplicationUnit;
import de.upb.ra.api.frontend.CallSite;
import de.upb.ra.api.frontend.MethodFacts;

import java.util.List;

/**
 * The facts of the Java AST front end. They are computed once, when the front end is created.
 */
final class JavaAstFacts {
    private JavaAstFacts() {
    }

    record Unit(String getName, List<Method> getMethods) implements ApplicationUnit {
    }

    record Method(String getMethodId,
                  List<String> getMethodAnnotations,
                  List<String> getParameterAnnotations,
                  List<CallSite> getCallSites,
                  int getFirstSourceLine) implements MethodFacts {
        /** The method id already is the readable signature ({@code pkg.Class: returnType name(paramType,...)}). */
        @Override
        public String getDisplaySignature() {
            return getMethodId;
        }
    }
}
