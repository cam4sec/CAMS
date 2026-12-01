package de.upb.ra.api.srm;

/**
 * A CWE linked to an SRM with a confidence between 0 and 1.
 *
 * @param cwe CWE id, for example {@code CWE-89}. The CWE weight is looked up by the core from the
 *            weakness categories file, so it is not part of the SRM.
 */
public record ScoredCwe(String cwe, double confidence) {
}
