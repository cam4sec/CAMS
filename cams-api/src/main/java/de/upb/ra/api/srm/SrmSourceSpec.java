package de.upb.ra.api.srm;

/**
 * Where to load SRMs from.
 *
 * @param type              provider type, for example {@code SWAN} or {@code SECUCHECK} (compared without case)
 * @param location          file or directory path, or a class path resource name; may be null for built in sources
 * @param classpathResource true if {@code location} is a class path resource of the provider
 * @param language          optional language filter for sources that contain SRMs of several languages
 *                          (for example {@code python}); may be null
 */
public record SrmSourceSpec(String type, String location, boolean classpathResource, String language) {
    public SrmSourceSpec(String type, String location, boolean classpathResource) {
        this(type, location, classpathResource, null);
    }
}
