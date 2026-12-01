package de.upb.ra.api.srm;

/**
 * Role of an SRM in the data flow (taint analysis).
 */
public enum SrmRole {
    SOURCE,
    SINK,
    SANITIZER,
    PROPAGATOR
}
