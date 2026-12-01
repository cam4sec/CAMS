package de.upb.ra.srm.providers.spring;

import de.upb.ra.api.srm.MatchKind;
import de.upb.ra.api.srm.ScoredCwe;
import de.upb.ra.api.srm.ScoredRole;
import de.upb.ra.api.srm.SrmDefinition;
import de.upb.ra.api.srm.SrmLoadContext;
import de.upb.ra.api.srm.SrmRole;
import lombok.val;

import java.util.LinkedHashMap;

/**
 * SRMs that CAMS uses in the computation but that are not method calls: Spring annotations.
 * They are written in the CAMS SRM format as annotation SRMs, so the core matches them like any other SRM.
 */
public final class AnnotationSrms {
    // Spring @ResponseBody: the return value is written to the HTTP response, so it is treated as an XSS sink
    public static final String RESPONSE_BODY = "@ResponseBody";
    public static final String RESPONSE_BODY_ANNOTATION = "org.springframework.web.bind.annotation.ResponseBody";
    public static final String RESPONSE_BODY_CWE = "CWE-80";

    // Spring @RequestParam: the parameter value comes straight from the HTTP request (user input), so it is
    // treated as a source. CWE-20 (Improper Input Validation) puts it in the Source Exposure category.
    // It is counted once for every parameter that has the annotation.
    public static final String REQUEST_PARAM = "@RequestParam";
    public static final String REQUEST_PARAM_ANNOTATION = "org.springframework.web.bind.annotation.RequestParam";
    public static final String REQUEST_PARAM_CWE = "CWE-20";

    private AnnotationSrms() {
    }

    public static SrmDefinition responseBodySink() {
        return new SrmDefinition(RESPONSE_BODY, MatchKind.METHOD_ANNOTATION, RESPONSE_BODY_ANNOTATION, null)
                .addRole(new ScoredRole(SrmRole.SINK, 1.0))
                .addCwe(new ScoredCwe(RESPONSE_BODY_CWE, 1.0));
    }

    public static SrmDefinition requestParamSource() {
        return new SrmDefinition(REQUEST_PARAM, MatchKind.PARAMETER_ANNOTATION, REQUEST_PARAM_ANNOTATION, null)
                .addRole(new ScoredRole(SrmRole.SOURCE, 1.0))
                .addCwe(new ScoredCwe(REQUEST_PARAM_CWE, 1.0));
    }

    /**
     * All annotation based SRMs that can be used with the configured weakness categories.
     * An SRM is only added if its CWE is part of the weakness categories.
     */
    public static LinkedHashMap<String, SrmDefinition> getActiveAnnotationSrms(SrmLoadContext context) {
        val result = new LinkedHashMap<String, SrmDefinition>();

        if (context.isKnownCwe(RESPONSE_BODY_CWE)) {
            result.put(RESPONSE_BODY, responseBodySink());
        }

        if (context.isKnownCwe(REQUEST_PARAM_CWE)) {
            result.put(REQUEST_PARAM, requestParamSource());
        }

        return result;
    }
}
