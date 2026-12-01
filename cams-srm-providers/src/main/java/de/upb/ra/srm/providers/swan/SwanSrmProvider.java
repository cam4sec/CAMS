package de.upb.ra.srm.providers.swan;

import de.upb.ra.api.srm.SrmDefinition;
import de.upb.ra.api.srm.SrmLoadContext;
import de.upb.ra.api.srm.SrmLoadException;
import de.upb.ra.api.srm.SrmProvider;
import de.upb.ra.api.srm.SrmSourceSpec;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.LinkedHashMap;
import java.util.List;

/**
 * SRMs from SWAN JSON files (type {@code SWAN}). Every entry becomes a method signature SRM in Soot notation.
 * The default SRMs of CAMS are SWAN files on the class path.
 */
public class SwanSrmProvider implements SrmProvider {
    public static final String TYPE = "SWAN";

    /**
     * Default SRM files, in priority order.
     */
    public static final List<String> DEFAULT_SRM_RESOURCES = List.of(
            "default_srms/swan_training_dataset/srm-catalog.json",
            "default_srms/swan_training_dataset/srm-owasp-benchmark-catalog.json",
            "default_srms/swan_training_dataset/srm-owasp-webgoat-catalog.json"
    );

    @Override
    public String getType() {
        return TYPE;
    }

    /**
     * The default SRM sources of CAMS, in priority order.
     */
    public static List<SrmSourceSpec> defaultSources() {
        return DEFAULT_SRM_RESOURCES.stream()
                .map(resource -> new SrmSourceSpec(TYPE, resource, true))
                .toList();
    }

    @Override
    public LinkedHashMap<String, SrmDefinition> load(SrmSourceSpec source, SrmLoadContext context) throws SrmLoadException {
        if (source.classpathResource()) {
            try (InputStream in = SwanSrmProvider.class.getClassLoader().getResourceAsStream(source.location())) {
                if (in == null) {
                    throw new SrmLoadException("Default SRM file not found: " + source.location());
                }
                return new DataReader(context).loadASwanPredictionDataFile(source.location(), in);
            } catch (IOException e) {
                throw new SrmLoadException("Failed to load the SWAN SRM " + source.location(), e);
            }
        }

        File file = new File(source.location());
        try (InputStream in = new FileInputStream(file)) {
            return new DataReader(context).loadASwanPredictionDataFile(file.getAbsolutePath(), in);
        } catch (IOException e) {
            throw new SrmLoadException("Failed to load the SWAN SRM " + e.getMessage(), e);
        }
    }
}
