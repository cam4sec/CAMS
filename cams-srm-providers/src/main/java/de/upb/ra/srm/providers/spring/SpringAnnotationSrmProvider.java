package de.upb.ra.srm.providers.spring;

import de.upb.ra.api.srm.SrmDefinition;
import de.upb.ra.api.srm.SrmLoadContext;
import de.upb.ra.api.srm.SrmProvider;
import de.upb.ra.api.srm.SrmSourceSpec;

import java.util.LinkedHashMap;

/**
 * Built in Spring annotation SRMs (type {@code SPRING_ANNOTATIONS}): {@code @ResponseBody} and {@code @RequestParam}.
 * Used unless {@code ignoreDefaultAnnotationSrms} is true.
 */
public class SpringAnnotationSrmProvider implements SrmProvider {
    public static final String TYPE = "SPRING_ANNOTATIONS";

    @Override
    public String getType() {
        return TYPE;
    }

    public static SrmSourceSpec defaultSource() {
        return new SrmSourceSpec(TYPE, null, false);
    }

    @Override
    public LinkedHashMap<String, SrmDefinition> load(SrmSourceSpec source, SrmLoadContext context) {
        return AnnotationSrms.getActiveAnnotationSrms(context);
    }
}
