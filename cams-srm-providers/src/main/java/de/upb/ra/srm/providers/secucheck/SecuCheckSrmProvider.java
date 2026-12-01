package de.upb.ra.srm.providers.secucheck;

import de.upb.ra.api.srm.SrmDefinition;
import de.upb.ra.api.srm.SrmLoadContext;
import de.upb.ra.api.srm.SrmLoadException;
import de.upb.ra.api.srm.SrmProvider;
import de.upb.ra.api.srm.SrmSourceSpec;

import java.io.File;
import java.util.LinkedHashMap;

/**
 * SRMs from SecuCheck FluentTQL specifications (type {@code SECUCHECK}): a directory with compiled specification
 * jars. Every SRM becomes a method signature SRM in Soot notation.
 */
public class SecuCheckSrmProvider implements SrmProvider {
    public static final String TYPE = "SECUCHECK";

    @Override
    public String getType() {
        return TYPE;
    }

    @Override
    public LinkedHashMap<String, SrmDefinition> load(SrmSourceSpec source, SrmLoadContext context) throws SrmLoadException {
        File srmPath = new File(source.location());
        if (!srmPath.exists() || !srmPath.isDirectory()) {
            throw new SrmLoadException("Failed to load the SRM from because of invalid path: " + source.location());
        }

        FluentTqlProcessor fluentTqlProcessor = new FluentTqlProcessor();
        if (!fluentTqlProcessor.processFluentTQLSpecificationsPath(srmPath.getAbsolutePath(), context)) {
            throw new SrmLoadException("Failed to load the SecuCheck SRM: " + source.location());
        }

        return fluentTqlProcessor.getOptimizedSrmMethodInfoMap();
    }
}
