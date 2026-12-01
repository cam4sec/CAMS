package de.upb.ra.api.frontend;

import java.util.List;

/**
 * A unit of the application that contains methods, for example a Java class or a Python module.
 */
public interface ApplicationUnit {
    /**
     * Fully qualified name of the unit, for example {@code org.owasp.webgoat.lessons.xss.CrossSiteScriptingLesson5a}.
     * The optional root package filter of CAMS is applied to this name.
     */
    String getName();

    /**
     * All methods of this unit in a stable order.
     */
    List<? extends MethodFacts> getMethods();
}
