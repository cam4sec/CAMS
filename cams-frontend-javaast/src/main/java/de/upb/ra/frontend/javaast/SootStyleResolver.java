package de.upb.ra.frontend.javaast;

import com.sun.tools.javac.code.Kinds;
import com.sun.tools.javac.code.Symbol;
import com.sun.tools.javac.code.Symbol.ClassSymbol;
import com.sun.tools.javac.code.Symbol.MethodSymbol;
import com.sun.tools.javac.code.Symtab;
import com.sun.tools.javac.code.Type;
import com.sun.tools.javac.code.Types;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Turns a call into the method signature in Soot notation, the same way Soot resolves a method reference of the
 * bytecode ({@code SootMethodRef.resolve()}):
 * <ol>
 *   <li>start at the class named in the bytecode and walk up the super classes; the first class that declares the
 *       method wins; a library class (phantom in Soot) stops the walk and gets the method;</li>
 *   <li>otherwise search the interfaces (breadth first, for every class of the super class chain);</li>
 *   <li>otherwise the method stays in the class named in the bytecode.</li>
 * </ol>
 * Classes of the application and of the JDK are complete in Soot. Classes from library jars are phantom, because Soot
 * only gets the application folder (and the JDK) on its class path.
 */
final class SootStyleResolver {
    private final Types types;
    private final Symtab syms;
    private final Set<ClassSymbol> applicationClasses;
    /** Sub signatures (name and descriptor) of the methods a class declares, computed once per class. */
    private final Map<ClassSymbol, Set<String>> declaredSubSignatures = new HashMap<>();
    private final Map<String, String> cache = new HashMap<>();

    SootStyleResolver(Types types, Symtab syms, Set<ClassSymbol> applicationClasses) {
        this.types = types;
        this.syms = syms;
        this.applicationClasses = applicationClasses;
    }

    /**
     * @param declaringClass the class named in the bytecode ({@code null} for arrays, which Soot treats as java.lang.Object)
     * @param method         the called method (its erased external type gives the descriptor)
     * @return the target in Soot notation without angle brackets, for example {@code java.sql.Statement: void close()}
     */
    String resolve(ClassSymbol declaringClass, MethodSymbol method) {
        ClassSymbol start = declaringClass == null ? (ClassSymbol) syms.objectType.tsym : declaringClass;
        String subSignature = subSignature(method);
        String key = start.flatname + "|" + subSignature;
        String cached = cache.get(key);
        if (cached != null) {
            return cached;
        }
        ClassSymbol owner = findOwner(start, subSignature);
        String result = className(owner) + ": " + subSignature;
        cache.put(key, result);
        return result;
    }

    private ClassSymbol findOwner(ClassSymbol start, String subSignature) {
        for (ClassSymbol c = start; c != null; c = sootSuperclass(c)) {
            if (declares(c, subSignature) || isPhantom(c)) {
                return c;
            }
        }
        for (ClassSymbol c = start; c != null; c = sootSuperclass(c)) {
            Deque<ClassSymbol> queue = new ArrayDeque<>(interfaces(c));
            while (!queue.isEmpty()) {
                ClassSymbol i = queue.poll();
                if (declares(i, subSignature)) {
                    return i;
                }
                queue.addAll(interfaces(i));
            }
            if (isPhantom(c)) {
                break;
            }
        }
        return start;
    }

    /**
     * A class that is neither part of the application nor of the JDK comes from a library jar. Soot does not load
     * library jars, so such a class is phantom: it has no methods, no super class and no interfaces.
     */
    boolean isPhantom(ClassSymbol c) {
        if (applicationClasses.contains(c)) {
            return false;
        }
        Symbol.ModuleSymbol module = c.packge().modle;
        return module == null || module == syms.unnamedModule || module == syms.noModule;
    }

    /** In Soot an interface has java.lang.Object as super class, and java.lang.Object and phantom classes have none. */
    private ClassSymbol sootSuperclass(ClassSymbol c) {
        if (isPhantom(c) || c == syms.objectType.tsym) {
            return null;
        }
        Type superType = types.supertype(c.type);
        if (superType == null || !superType.hasTag(com.sun.tools.javac.code.TypeTag.CLASS)) {
            return (ClassSymbol) syms.objectType.tsym;
        }
        return (ClassSymbol) superType.tsym;
    }

    private List<ClassSymbol> interfaces(ClassSymbol c) {
        if (isPhantom(c)) {
            return List.of();
        }
        return types.interfaces(c.type).stream()
                .filter(t -> t.tsym instanceof ClassSymbol)
                .map(t -> (ClassSymbol) t.tsym)
                .toList();
    }

    private boolean declares(ClassSymbol c, String subSignature) {
        if (isPhantom(c)) {
            return false;
        }
        return declaredSubSignatures.computeIfAbsent(c, this::computeDeclared).contains(subSignature);
    }

    private Set<String> computeDeclared(ClassSymbol c) {
        Set<String> result = new HashSet<>();
        for (Symbol member : c.members().getSymbols(sym -> sym.kind == Kinds.Kind.MTH)) {
            result.add(subSignature((MethodSymbol) member));
        }
        return result;
    }

    /** Return type, name and parameter types of the method as they are written in the bytecode. */
    String subSignature(MethodSymbol method) {
        Type external = method.externalType(types);
        StringBuilder sb = new StringBuilder();
        sb.append(typeName(external.getReturnType())).append(' ').append(quote(method.name.toString())).append('(');
        boolean first = true;
        for (Type p : external.getParameterTypes()) {
            if (!first) {
                sb.append(',');
            }
            sb.append(typeName(p));
            first = false;
        }
        return sb.append(')').toString();
    }

    /** Binary class name, with the parts that are Jimple keywords in quotes (as Soot writes them). */
    String className(ClassSymbol c) {
        String name = c.flatname.toString();
        if (name.indexOf('.') < 0) {
            return quote(name);
        }
        StringBuilder sb = new StringBuilder();
        for (String part : name.split("\\.")) {
            if (sb.length() > 0) {
                sb.append('.');
            }
            sb.append(quote(part));
        }
        return sb.toString();
    }

    /** Soot puts names that are Jimple keywords in single quotes (Scene.quotedNameOf). */
    static String quote(String name) {
        return JIMPLE_KEYWORDS.contains(name) ? "'" + name + "'" : name;
    }

    private static final Set<String> JIMPLE_KEYWORDS = Set.of("abstract", "annotation", "boolean", "break", "breakpoint",
            "byte", "case", "catch", "char", "class", "cls", "cmp", "cmpg", "cmpl", "default", "double", "dynamicinvoke",
            "entermonitor", "enum", "exitmonitor", "extends", "final", "float", "from", "goto", "if", "implements",
            "instanceof", "int", "interface", "interfaceinvoke", "lengthof", "long", "lookupswitch", "native", "neg", "new",
            "newarray", "newmultiarray", "nop", "null", "null_type", "private", "protected", "public", "ret", "return",
            "short", "specialinvoke", "static", "staticinvoke", "strictfp", "synchronized", "tableswitch", "throw",
            "throws", "to", "transient", "unknown", "virtualinvoke", "void", "volatile", "with");

    /** Type name in Soot notation: primitive names, binary class names ({@code a.B$C}) and {@code []} for arrays. */
    String typeName(Type type) {
        Type t = types.erasure(type);
        switch (t.getTag()) {
            case BYTE: return "byte";
            case CHAR: return "char";
            case SHORT: return "short";
            case INT: return "int";
            case LONG: return "long";
            case FLOAT: return "float";
            case DOUBLE: return "double";
            case BOOLEAN: return "boolean";
            case VOID: return "void";
            case ARRAY: return typeName(types.elemtype(t)) + "[]";
            case CLASS: return className((ClassSymbol) t.tsym);
            case BOT: return "java.lang.Object";
            default: return t.toString();
        }
    }
}
