package de.upb.ra.api.frontend;

/**
 * One call in a method.
 *
 * @param targetId   the called method in the notation of the front end (see {@link CodeFrontend#getSignatureNotation()})
 * @param lineNumber source line of the call, or -1 if it is not known
 */
public record CallSite(String targetId, int lineNumber) {
}
