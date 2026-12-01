package de.upb.ra.metrics;

import lombok.val;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;

/**
 * SRMs that CAMS uses in the computation but that are not method calls (for example annotations).
 * They are defined only here, so the computation and the additional_info.json output always use the same definition.
 */
public final class AnnotationSrms {
    // Spring @ResponseBody: the return value is written to the HTTP response, so it is treated as an XSS sink
    public static final String RESPONSE_BODY = "@ResponseBody";
    public static final String RESPONSE_BODY_ANNOTATION_TYPE = "Lorg/springframework/web/bind/annotation/ResponseBody;";
    public static final String RESPONSE_BODY_CWE = "CWE-80";

    // Spring @RequestParam: the parameter value comes straight from the HTTP request (user input), so it is
    // treated as a source. CWE-20 (Improper Input Validation) puts it in the Source Exposure category.
    // It is counted once for every parameter that has the annotation.
    public static final String REQUEST_PARAM = "@RequestParam";
    public static final String REQUEST_PARAM_ANNOTATION_TYPE = "Lorg/springframework/web/bind/annotation/RequestParam;";
    public static final String REQUEST_PARAM_CWE = "CWE-20";

    private AnnotationSrms() {
    }

    public static WiSeM responseBodySink(Map<String, Double> cweWeightsMap) {
        return new WiSeM(
                RESPONSE_BODY,
                Set.of(new TaintSpecificScoredSrm(TaintSpecificSrm.SINK, 1.0)),
                Set.of(new CweSpecificScoredSrm(new CweSpecificSrm(RESPONSE_BODY_CWE, cweWeightsMap.get(RESPONSE_BODY_CWE)), 1.0))
        );
    }

    public static WiSeM requestParamSource(Map<String, Double> cweWeightsMap) {
        return new WiSeM(
                REQUEST_PARAM,
                Set.of(new TaintSpecificScoredSrm(TaintSpecificSrm.SOURCE, 1.0)),
                Set.of(new CweSpecificScoredSrm(new CweSpecificSrm(REQUEST_PARAM_CWE, cweWeightsMap.get(REQUEST_PARAM_CWE)), 1.0))
        );
    }

    /**
     * All annotation based SRMs that the computation can use with the given configuration.
     * The conditions here must match the ones in SCLCalculator.computeWiSeM.
     */
    public static Map<String, WiSeM> getActiveAnnotationSrms(boolean ignoreDefaultAnnotationSrms,
                                                             Map<String, String> cweToWeaknessCategoryMap,
                                                             Map<String, Double> cweWeightsMap) {
        val result = new HashMap<String, WiSeM>();

        if (!ignoreDefaultAnnotationSrms && cweToWeaknessCategoryMap.containsKey(RESPONSE_BODY_CWE)) {
            result.put(RESPONSE_BODY, responseBodySink(cweWeightsMap));
        }

        if (!ignoreDefaultAnnotationSrms && cweToWeaknessCategoryMap.containsKey(REQUEST_PARAM_CWE)) {
            result.put(REQUEST_PARAM, requestParamSource(cweWeightsMap));
        }

        return result;
    }
}
