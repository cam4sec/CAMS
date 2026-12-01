package de.upb.ra.api.frontend;

/**
 * One imported module or name, for example {@code subprocess} or {@code Crypto.Cipher.AES}.
 *
 * @param name       fully qualified name that is imported
 * @param lineNumber source line of the import, or -1 if it is not known
 */
public record ImportFact(String name, int lineNumber) {
}
