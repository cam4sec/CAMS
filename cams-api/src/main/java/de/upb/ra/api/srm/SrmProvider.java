package de.upb.ra.api.srm;

import java.util.LinkedHashMap;

/**
 * Loads SRMs from one source format (for example SWAN JSON or SecuCheck FluentTQL) and translates them
 * into the CAMS SRM format. The provider decides the {@link MatchKind} of every SRM, usually because the whole
 * format contains only one kind.
 */
public interface SrmProvider {
    /**
     * Type name used in the configuration, for example {@code SWAN}.
     */
    String getType();

    /**
     * Loads one source.
     *
     * @return the SRMs keyed by their id, in a stable order
     */
    LinkedHashMap<String, SrmDefinition> load(SrmSourceSpec source, SrmLoadContext context) throws SrmLoadException;
}
