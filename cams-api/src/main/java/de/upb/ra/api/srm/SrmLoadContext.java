package de.upb.ra.api.srm;

/**
 * Information a provider may need while translating SRMs.
 */
public interface SrmLoadContext {
    /**
     * True if the CWE is part of the configured weakness categories. Providers use this to skip SRMs
     * that CAMS cannot rate.
     */
    boolean isKnownCwe(String cwe);
}
