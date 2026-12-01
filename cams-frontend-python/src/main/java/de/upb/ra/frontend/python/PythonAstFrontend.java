package de.upb.ra.frontend.python;

import de.upb.ra.api.frontend.ApplicationUnit;
import de.upb.ra.api.frontend.CodeFrontend;
import de.upb.ra.frontend.facts.FactsFileFrontend;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.List;

/**
 * Code front end for Python source code, based on Python's own {@code ast} module.
 * <p>
 * It runs the script {@code cams_python_frontend.py} (shipped in this jar, standard library only) with Python 3 and
 * reads the program facts it writes. The Python interpreter is {@code python3}, or the value of the environment
 * variable {@code CAMS_PYTHON}.
 * <p>
 * Method ids look like {@code app.views:UserView.get}; call targets use the notation {@code python} of the CAMS
 * Python SRMs ({@code subprocess.run}, {@code sqlite3.connect().execute}).
 */
public class PythonAstFrontend implements CodeFrontend {
    public static final String NAME = "python-ast";
    public static final String SIGNATURE_NOTATION = "python";
    static final String SCRIPT_RESOURCE = "cams_python_frontend.py";

    private final FactsFileFrontend facts;

    private PythonAstFrontend(FactsFileFrontend facts) {
        this.facts = facts;
    }

    /**
     * Extracts the program facts of all Python files below {@code sourceDirectory}.
     *
     * @param factsOutput where the program facts JSON is written (kept for inspection)
     */
    public static PythonAstFrontend create(File sourceDirectory, File factsOutput) throws IOException {
        Path script = Files.createTempFile("cams_python_frontend", ".py");
        try {
            try (InputStream in = PythonAstFrontend.class.getClassLoader().getResourceAsStream(SCRIPT_RESOURCE)) {
                if (in == null) {
                    throw new IOException("Resource not found: " + SCRIPT_RESOURCE);
                }
                Files.copy(in, script, StandardCopyOption.REPLACE_EXISTING);
            }

            String python = System.getenv().getOrDefault("CAMS_PYTHON", "python3");
            Process process = new ProcessBuilder(python, script.toString(),
                    sourceDirectory.getAbsolutePath(), factsOutput.getAbsolutePath())
                    .inheritIO()
                    .start();
            int exitCode = process.waitFor();
            if (exitCode != 0) {
                throw new IOException("The Python front end failed with exit code " + exitCode + " (interpreter: " + python + ")");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted while running the Python front end", e);
        } finally {
            Files.deleteIfExists(script);
        }

        FactsFileFrontend facts = FactsFileFrontend.read(NAME, factsOutput);
        if (!SIGNATURE_NOTATION.equals(facts.getSignatureNotation())) {
            throw new IOException("Unexpected signature notation from the Python front end: " + facts.getSignatureNotation());
        }
        return new PythonAstFrontend(facts);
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
    public List<? extends ApplicationUnit> getApplicationUnits() {
        return facts.getApplicationUnits();
    }

    public List<String> getWarnings() {
        return facts.getWarnings();
    }
}
