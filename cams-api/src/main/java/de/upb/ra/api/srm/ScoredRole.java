package de.upb.ra.api.srm;

/**
 * A data flow role of an SRM with a confidence between 0 and 1.
 */
public record ScoredRole(SrmRole role, double confidence) {
}
