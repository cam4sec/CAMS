package de.upb.ra.srm.providers;

import de.upb.ra.api.srm.SrmProvider;
import de.upb.ra.srm.providers.cams.CamsSrmFormatProvider;
import de.upb.ra.srm.providers.collection.SrmCollectionProvider;
import de.upb.ra.srm.providers.secucheck.SecuCheckSrmProvider;
import de.upb.ra.srm.providers.spring.SpringAnnotationSrmProvider;
import de.upb.ra.srm.providers.swan.SwanSrmProvider;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * All available SRM providers, by type (the type in the configuration is compared without case).
 */
public final class SrmProviders {
    private static final Map<String, SrmProvider> PROVIDERS = new LinkedHashMap<>();

    static {
        register(new SwanSrmProvider());
        register(new SecuCheckSrmProvider());
        register(new SpringAnnotationSrmProvider());
        register(new CamsSrmFormatProvider());
        register(new SrmCollectionProvider());
    }

    private SrmProviders() {
    }

    private static void register(SrmProvider provider) {
        PROVIDERS.put(provider.getType().toUpperCase(Locale.ROOT), provider);
    }

    public static Optional<SrmProvider> forType(String type) {
        if (type == null) {
            return Optional.empty();
        }
        return Optional.ofNullable(PROVIDERS.get(type.toUpperCase(Locale.ROOT)));
    }
}
