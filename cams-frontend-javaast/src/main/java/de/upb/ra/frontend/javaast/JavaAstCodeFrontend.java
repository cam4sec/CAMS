package de.upb.ra.frontend.javaast;

import com.sun.tools.javac.api.JavacTaskImpl;
import com.sun.tools.javac.api.JavacTool;
import com.sun.tools.javac.code.Symbol.ClassSymbol;
import com.sun.tools.javac.code.Symtab;
import com.sun.tools.javac.code.Types;
import com.sun.tools.javac.comp.AttrContext;
import com.sun.tools.javac.comp.Env;
import com.sun.tools.javac.comp.Resolve;
import com.sun.tools.javac.comp.Todo;
import com.sun.tools.javac.main.JavaCompiler;
import com.sun.tools.javac.tree.JCTree.JCClassDecl;
import com.sun.tools.javac.util.Context;
import com.sun.tools.javac.util.Names;
import com.sun.tools.javac.util.Pair;
import de.upb.ra.api.frontend.CodeFrontend;

import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.StandardLocation;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Queue;
import java.util.Set;
import java.util.stream.Stream;

/**
 * Code front end for Java source code, based on the syntax tree of the Java compiler (javac) of the running JDK.
 * <p>
 * javac parses the sources, runs the annotation processors (for example Lombok), resolves all names and types and
 * desugars the trees (inner classes, lambdas, enhanced for loops, autoboxing, string switches, try with resources,
 * generics erasure and bridge methods). No bytecode is written. {@link BytecodeEmulator} then walks the desugared
 * trees and gives CAMS the same facts the {@code java-soot} front end gets from the compiled classes: the same
 * methods, call sites, lines and annotations, with call targets resolved like Soot resolves them.
 * <p>
 * Only the sources and the library jars are needed, the application does not have to be compiled first. The facts
 * equal the facts of {@code java-soot} when the classes given to Soot were compiled from the same sources by the
 * javac of the JDK that runs CAMS.
 */
public final class JavaAstCodeFrontend implements CodeFrontend {
    public static final String NAME = "java-ast";
    public static final String SIGNATURE_NOTATION = "soot";
    private static final int MAX_REPORTED_ERRORS = 20;

    private final List<JavaAstFacts.Unit> units;

    private JavaAstCodeFrontend(List<JavaAstFacts.Unit> units) {
        this.units = units;
    }

    /**
     * Compiles the sources to desugared syntax trees and computes the facts of all classes.
     *
     * @throws IOException if the sources do not compile with the given class path
     */
    public static JavaAstCodeFrontend create(JavaAstOptions options) throws IOException {
        checkCompilerAccess();
        Path scratch = Files.createTempDirectory("cams-java-ast");
        try {
            return new JavaAstCodeFrontend(computeFacts(options, scratch));
        } finally {
            deleteRecursively(scratch);
        }
    }

    private static List<JavaAstFacts.Unit> computeFacts(JavaAstOptions options, Path scratch) throws IOException {
        JavacTool tool = JavacTool.create();
        DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
        StandardJavaFileManager fileManager = tool.getStandardFileManager(diagnostics, Locale.ROOT, StandardCharsets.UTF_8);
        fileManager.setLocation(StandardLocation.CLASS_PATH, options.classPath());
        fileManager.setLocation(StandardLocation.CLASS_OUTPUT, List.of(scratch.toFile()));
        fileManager.setLocation(StandardLocation.SOURCE_OUTPUT, List.of(scratch.toFile()));
        fileManager.setLocation(StandardLocation.SOURCE_PATH, List.of());

        List<String> javacOptions = new ArrayList<>(List.of("-encoding", "UTF-8", "-g", "-nowarn", "-Xlint:none", "-implicit:none"));
        if (options.annotationProcessorPath().isEmpty()) {
            javacOptions.add("-proc:none");
        } else {
            fileManager.setLocation(StandardLocation.ANNOTATION_PROCESSOR_PATH, options.annotationProcessorPath());
        }

        JavacTaskImpl task = (JavacTaskImpl) tool.getTask(null, fileManager, diagnostics, javacOptions, null,
                fileManager.getJavaFileObjectsFromFiles(options.sourceFiles()));
        long t0 = System.nanoTime();
        task.enter(); // parses the sources and runs the annotation processors
        long t1 = System.nanoTime();
        Context context = task.getContext();
        JavaCompiler compiler = JavaCompiler.instance(context);
        Queue<Env<AttrContext>> attributed = compiler.attribute(Todo.instance(context));
        failOnErrors(compiler, diagnostics);
        long t2 = System.nanoTime();
        Queue<Env<AttrContext>> flowed = compiler.flow(attributed);
        long t3 = System.nanoTime();
        failOnErrors(compiler, diagnostics);
        Queue<Pair<Env<AttrContext>, JCClassDecl>> desugared = compiler.desugar(flowed);
        failOnErrors(compiler, diagnostics);
        long t4 = System.nanoTime();

        Set<ClassSymbol> applicationClasses = new HashSet<>();
        for (Pair<Env<AttrContext>, JCClassDecl> pair : desugared) {
            applicationClasses.add(pair.snd.sym);
        }
        Types types = Types.instance(context);
        Symtab syms = Symtab.instance(context);
        SootStyleResolver resolver = new SootStyleResolver(types, syms, applicationClasses);
        BytecodeEmulator emulator = new BytecodeEmulator(types, syms, Names.instance(context), Resolve.instance(context), resolver);

        List<JavaAstFacts.Unit> result = new ArrayList<>();
        for (Pair<Env<AttrContext>, JCClassDecl> pair : desugared) {
            result.add(emulator.translate(pair.snd, pair.fst));
        }
        // A stable order. (Soot gives the classes in the order the file system lists the class folder.)
        result.sort(Comparator.comparing(JavaAstFacts.Unit::getName));
        if (Boolean.getBoolean("cams.javaast.timing")) {
            System.err.printf("java-ast: parse+enter %d ms, attribute %d ms, flow %d ms, desugar %d ms, facts %d ms%n",
                    (t1 - t0) / 1_000_000, (t2 - t1) / 1_000_000, (t3 - t2) / 1_000_000, (t4 - t3) / 1_000_000,
                    (System.nanoTime() - t4) / 1_000_000);
        }
        fileManager.close();
        return result;
    }

    private static void failOnErrors(JavaCompiler compiler, DiagnosticCollector<JavaFileObject> diagnostics) throws IOException {
        if (compiler.errorCount() == 0) {
            return;
        }
        StringBuilder sb = new StringBuilder("The Java sources do not compile (" + compiler.errorCount()
                + " errors). Check the source path, the class path and the annotation processor path of the java-ast front end.");
        int reported = 0;
        for (Diagnostic<? extends JavaFileObject> d : diagnostics.getDiagnostics()) {
            if (d.getKind() == Diagnostic.Kind.ERROR && reported++ < MAX_REPORTED_ERRORS) {
                sb.append(System.lineSeparator()).append("  ")
                        .append(d.getSource() == null ? "" : d.getSource().getName() + ":" + d.getLineNumber() + ": ")
                        .append(d.getMessage(Locale.ROOT));
            }
        }
        throw new IOException(sb.toString());
    }

    /**
     * The front end uses javac's internal API, which the module jdk.compiler only opens to code that is allowed to
     * use it (Add-Exports in the jar manifest, or --add-exports on the command line).
     */
    private static void checkCompilerAccess() throws IOException {
        Module compilerModule = ModuleLayer.boot().findModule("jdk.compiler").orElse(null);
        if (compilerModule == null) {
            throw new IOException("The java-ast front end needs a JDK (the module jdk.compiler is missing).");
        }
        Module self = JavaAstCodeFrontend.class.getModule();
        for (String pkg : List.of("api", "code", "comp", "jvm", "main", "tree", "util")) {
            if (!compilerModule.isExported("com.sun.tools.javac." + pkg, self)) {
                throw new IOException("The java-ast front end needs access to javac: start java with "
                        + "--add-exports jdk.compiler/com.sun.tools.javac." + pkg + "=ALL-UNNAMED (and the same for "
                        + "api, code, comp, jvm, main, tree and util), or run the CAMS jar with java -jar.");
            }
        }
    }

    private static void deleteRecursively(Path dir) {
        try (Stream<Path> paths = Files.walk(dir)) {
            paths.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        } catch (IOException ignored) {
            // only a temporary folder
        }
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
    public List<JavaAstFacts.Unit> getApplicationUnits() {
        return units;
    }

    /** Convenience for tests and tools. */
    public static JavaAstCodeFrontend create(List<File> sourceFiles, List<File> classPath, List<File> processorPath) throws IOException {
        return create(new JavaAstOptions(sourceFiles, classPath, processorPath));
    }
}
