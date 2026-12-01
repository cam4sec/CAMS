package de.upb.ra.api.srm;

/**
 * Thrown when a provider cannot load an SRM source.
 */
public class SrmLoadException extends Exception {
    public SrmLoadException(String message) {
        super(message);
    }

    public SrmLoadException(String message, Throwable cause) {
        super(message, cause);
    }
}
