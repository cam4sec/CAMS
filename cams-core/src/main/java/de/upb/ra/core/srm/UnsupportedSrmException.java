package de.upb.ra.core.srm;

import java.util.List;

/**
 * Thrown when some SRMs cannot be matched with the active front end, for example SRMs written as Soot signatures
 * used with a Python front end. Without this check such SRMs would silently never match.
 */
public class UnsupportedSrmException extends Exception {
    private final List<String> unsupportedSrms;

    public UnsupportedSrmException(String frontendNotation, List<String> unsupportedSrms) {
        super(unsupportedSrms.size() + " SRM(s) cannot be matched with the active front end (signature notation '"
                + frontendNotation + "'). First ones: " + unsupportedSrms.subList(0, Math.min(5, unsupportedSrms.size())));
        this.unsupportedSrms = List.copyOf(unsupportedSrms);
    }

    public List<String> getUnsupportedSrms() {
        return unsupportedSrms;
    }
}
