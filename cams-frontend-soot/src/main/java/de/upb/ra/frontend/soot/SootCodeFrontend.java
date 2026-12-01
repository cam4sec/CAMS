package de.upb.ra.frontend.soot;

import de.fraunhofer.iem.JimpleProvider;
import de.fraunhofer.iem.JimpleProviderBuilder;
import de.upb.ra.api.frontend.ApplicationUnit;
import de.upb.ra.api.frontend.CodeFrontend;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * Code front end for Java bytecode, based on Soot (through the JimpleProvider library).
 * <p>
 * Method ids and call site targets use the Soot signature notation without angle brackets:
 * {@code pkg.Class: returnType name(paramType,paramType)}.
 */
public class SootCodeFrontend implements CodeFrontend {
    public static final String NAME = "java-soot";
    public static final String SIGNATURE_NOTATION = "soot";

    private final JimpleProvider jimpleProvider;

    public SootCodeFrontend(JimpleProvider jimpleProvider) {
        this.jimpleProvider = jimpleProvider;
    }

    /**
     * Loads the compiled classes in the given directory into Soot.
     */
    public static SootCodeFrontend create(File appClassPath) throws IOException {
        JimpleProvider jimpleProvider = new JimpleProviderBuilder()
                .appClassPath(appClassPath.getAbsolutePath())
                .build();
        return new SootCodeFrontend(jimpleProvider);
    }

    @Override
    public String getName() {
        return NAME;
    }

    @Override
    public String getSignatureNotation() {
        return SIGNATURE_NOTATION;
    }

    @Override
    public List<SootApplicationUnit> getApplicationUnits() {
        List<SootApplicationUnit> units = new ArrayList<>();
        for (var sootClass : jimpleProvider.getAllApplicationClasses()) {
            units.add(new SootApplicationUnit(sootClass, jimpleProvider));
        }
        return units;
    }

    /**
     * Removes the angle brackets Soot puts around signatures: {@code <a.B: void c()>} becomes {@code a.B: void c()}.
     */
    static String stripAngleBrackets(String sootSignature) {
        return sootSignature.replaceFirst("^<", "").replaceFirst(">$", "");
    }
}
