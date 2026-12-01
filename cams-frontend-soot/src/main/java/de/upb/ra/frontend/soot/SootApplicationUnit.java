package de.upb.ra.frontend.soot;

import de.fraunhofer.iem.JimpleProvider;
import de.upb.ra.api.frontend.ApplicationUnit;
import soot.SootClass;

import java.util.ArrayList;
import java.util.List;

/**
 * A Java class seen through Soot.
 */
public class SootApplicationUnit implements ApplicationUnit {
    private final SootClass sootClass;
    private final JimpleProvider jimpleProvider;

    SootApplicationUnit(SootClass sootClass, JimpleProvider jimpleProvider) {
        this.sootClass = sootClass;
        this.jimpleProvider = jimpleProvider;
    }

    @Override
    public String getName() {
        return sootClass.getName();
    }

    @Override
    public List<SootMethodFacts> getMethods() {
        List<SootMethodFacts> methods = new ArrayList<>();
        for (var sootMethod : new ArrayList<>(sootClass.getMethods())) {
            methods.add(new SootMethodFacts(sootClass, sootMethod, jimpleProvider));
        }
        return methods;
    }
}
