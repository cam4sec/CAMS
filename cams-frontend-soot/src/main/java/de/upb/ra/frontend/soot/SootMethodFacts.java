package de.upb.ra.frontend.soot;

import de.fraunhofer.iem.JimpleProvider;
import de.upb.ra.api.frontend.CallSite;
import de.upb.ra.api.frontend.MethodFacts;
import de.upb.ra.methodSigUtil.SootMethodSignatureParser;
import soot.SootClass;
import soot.SootMethod;
import soot.tagkit.AnnotationTag;
import soot.tagkit.Tag;
import soot.tagkit.VisibilityAnnotationTag;
import soot.tagkit.VisibilityParameterAnnotationTag;

import java.util.ArrayList;
import java.util.List;

/**
 * Facts about one Java method seen through Soot. All values are computed when they are asked for.
 */
public class SootMethodFacts implements MethodFacts {
    private final SootClass sootClass;
    private final SootMethod sootMethod;
    private final JimpleProvider jimpleProvider;

    SootMethodFacts(SootClass sootClass, SootMethod sootMethod, JimpleProvider jimpleProvider) {
        this.sootClass = sootClass;
        this.sootMethod = sootMethod;
        this.jimpleProvider = jimpleProvider;
    }

    @Override
    public String getMethodId() {
        return SootCodeFrontend.stripAngleBrackets(sootMethod.getSignature());
    }

    @Override
    public String getDisplaySignature() {
        SootMethodSignatureParser sigParser = new SootMethodSignatureParser(getMethodId());
        return sigParser.getClassName() + ": " + sigParser.getReturnType() + " " + sigParser.getMethodName()
                + "(" + String.join(",", sigParser.getParametersType()) + ")";
    }

    @Override
    public List<String> getMethodAnnotations() {
        List<String> annotations = new ArrayList<>();
        for (Tag tag : sootMethod.getTags()) {
            if (tag instanceof VisibilityAnnotationTag vat) {
                for (AnnotationTag at : vat.getAnnotations()) {
                    annotations.add(toQualifiedName(at.getType()));
                }
            }
        }
        return annotations;
    }

    @Override
    public List<String> getParameterAnnotations() {
        List<String> annotations = new ArrayList<>();
        for (Tag tag : sootMethod.getTags()) {
            if (tag instanceof VisibilityParameterAnnotationTag paramTag) {
                for (VisibilityAnnotationTag paramAnnotations : paramTag.getVisibilityAnnotations()) {
                    if (paramAnnotations == null || paramAnnotations.getAnnotations() == null) {
                        continue;
                    }
                    for (AnnotationTag at : paramAnnotations.getAnnotations()) {
                        annotations.add(toQualifiedName(at.getType()));
                    }
                }
            }
        }
        return annotations;
    }

    @Override
    public List<CallSite> getCallSites() {
        List<CallSite> callSites = new ArrayList<>();
        for (var invokedMethod : jimpleProvider.getAllInvokedMethodSignature(sootClass.getName(), sootMethod.getSignature())) {
            callSites.add(new CallSite(
                    SootCodeFrontend.stripAngleBrackets(invokedMethod.getInvokedMethodSignature()),
                    invokedMethod.getLineNumber()
            ));
        }
        return callSites;
    }

    /**
     * Smallest source line of the method body (-1 if the bytecode has no line number information).
     */
    @Override
    public int getFirstSourceLine() {
        try {
            if (!sootMethod.isConcrete()) {
                return -1;
            }
            int firstLine = Integer.MAX_VALUE;
            for (var unit : sootMethod.retrieveActiveBody().getUnits()) {
                int line = unit.getJavaSourceStartLineNumber();
                if (line > 0 && line < firstLine) {
                    firstLine = line;
                }
            }
            return firstLine == Integer.MAX_VALUE ? -1 : firstLine;
        } catch (RuntimeException e) {
            return -1;
        }
    }

    /**
     * Soot gives annotation types as JVM descriptors ({@code Lorg/example/Foo;}).
     * CAMS uses fully qualified names ({@code org.example.Foo}).
     */
    static String toQualifiedName(String annotationType) {
        if (annotationType.startsWith("L") && annotationType.endsWith(";")) {
            return annotationType.substring(1, annotationType.length() - 1).replace('/', '.');
        }
        return annotationType;
    }
}
