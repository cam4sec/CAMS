package de.upb.ra.api.frontend;

import java.util.List;

/**
 * Everything CAMS needs to know about one method. Implementations may compute the values lazily.
 */
public interface MethodFacts {
    /**
     * Canonical id of the method. It is used in all CAMS output files and must match the ground truth.
     * For Java this is the Soot signature without angle brackets, for example
     * {@code org.example.Foo: java.lang.String bar(int,java.lang.String)}.
     */
    String getMethodId();

    /**
     * Human readable signature, used in the xlsx report.
     */
    String getDisplaySignature();

    /**
     * Fully qualified names of the annotations (or decorators) on the method itself,
     * for example {@code org.springframework.web.bind.annotation.ResponseBody}.
     */
    List<String> getMethodAnnotations();

    /**
     * Fully qualified names of the annotations on the parameters, one entry for every annotation on every
     * parameter, in parameter order. A parameter annotation SRM is counted once for every entry.
     */
    List<String> getParameterAnnotations();

    /**
     * All call sites in the method, in the order the front end finds them.
     */
    List<CallSite> getCallSites();

    /**
     * Imports inside this method (for module level code: the module level imports), one entry per imported name.
     * Front ends for languages without imports in methods can keep the default.
     */
    default List<ImportFact> getImports() {
        return List.of();
    }

    /**
     * First source line of the method body, or -1 if it is not known. Used as the line of SRMs that have no
     * call site, such as annotations.
     */
    int getFirstSourceLine();
}
