package de.upb.ra.srm.providers.swan;

import de.upb.ra.api.srm.ScoredCwe;
import de.upb.ra.api.srm.ScoredRole;
import de.upb.ra.api.srm.SrmDefinition;
import de.upb.ra.api.srm.SrmLoadContext;
import de.upb.ra.api.srm.SrmRole;
import de.upb.ra.data.srmUtils.SrmDatasetReader;
import iem.fraunhofer.srm.catalog.Category;
import iem.fraunhofer.srm.catalog.Method;
import lombok.extern.slf4j.Slf4j;
import lombok.val;

import java.io.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.stream.Stream;

/**
 * Data reader for the given SWAN Srm Json file. It translates the SRMs into the CAMS SRM format.
 * Every SWAN SRM is a method signature in the Soot notation.
 *
 * @author Ranjith K
 */
@Slf4j
public class DataReader {
    // SWAN SRMs are method signatures written like Soot signatures without angle brackets
    public static final String SIGNATURE_NOTATION = "soot";

    private final SrmLoadContext context;

    public DataReader(SrmLoadContext context) {
        this.context = context;
    }

    public LinkedHashMap<String, SrmDefinition> loadASwanPredictionDataFile(String resourceName, InputStream srmCatalogStream) {
        log.info("Loading from " + resourceName);
        return getOptimizedSrmMethodInfoFrom(new SrmDatasetReader(srmCatalogStream));
    }

    public LinkedHashMap<String, SrmDefinition> loadAllSwanPredictionDataFiles(File rootDir) throws FileNotFoundException {
        List<File> jsonFiles = new ArrayList<>();

        if (!rootDir.exists()) {
            log.error("Given path does not exist: " + rootDir.getAbsolutePath());
            System.exit(-1);
        }

        if (!rootDir.isDirectory()) {
            log.error("Given path is not a directory: " + rootDir.getAbsolutePath());
            System.exit(-1);
        }

        try (Stream<Path> paths = Files.list(rootDir.toPath())) {
            jsonFiles.addAll(
                    paths.filter(Files::isRegularFile)
                            .filter(file -> file.toString().endsWith(".json"))
                            .map(Path::toFile)
                            .toList()
            );
        } catch (IOException ex) {
            ex.printStackTrace();
            System.exit(-1);
        }

        LinkedHashMap<String, SrmDefinition> data = new LinkedHashMap<>();

        for (File jsonFile : jsonFiles) {
            val returnedData = loadASwanPredictionDataFile(jsonFile.getAbsolutePath(), new FileInputStream(jsonFile));
            log.info("Loaded " + returnedData.size() + " records from " + jsonFile);
            data.putAll(returnedData);
        }

        return data;
    }

    private Set<ScoredRole> getTaintSpecificScoredFrom(Set<Category> srms) {
        val taintSpecificScoredSrms = new LinkedHashSet<ScoredRole>();


        for (Category category : srms) {
            if (!(category == Category.SOURCE) &&
                    !(category == Category.SINK) &&
                    !(category == Category.SANITIZER) &&
                    !(category == Category.PROPAGATOR)) {
                continue;
            }

            val srm = category.name();
            val temp = srm.split(":");

            if (temp.length == 1) {
                taintSpecificScoredSrms.add(new ScoredRole(
                        SrmRole.valueOf(temp[0].toUpperCase()),
                        1.0)
                );
            } else if (temp.length == 2) {
                try {
                    SrmRole taintType = SrmRole.valueOf(temp[0].toUpperCase());
                    taintSpecificScoredSrms.add(new ScoredRole(
                            taintType,
                            Double.parseDouble(temp[1])
                    ));
                } catch (IllegalArgumentException e) {
                    log.warn("Invalid TaintSpecificSrm type: " + temp[0]);
                    continue;
                }
            }
        }

        return taintSpecificScoredSrms;
    }

    private Set<ScoredCwe> getCweSpecificScoredFrom(Set<Category> srms) {
        val cweSpecificScoredSrms = new LinkedHashSet<ScoredCwe>();

        for (Category category : srms) {
            val srm = category.name();
            val temp = srm.split(":");
            val cwe = temp[0].toUpperCase().replace("-", "").replace("CWE", "CWE-");

            if (!context.isKnownCwe(cwe)) {
                return null;
            }

            if (temp.length == 1) {
                cweSpecificScoredSrms.add(new ScoredCwe(cwe, 1.0));
            } else if (temp.length == 2) {
                cweSpecificScoredSrms.add(new ScoredCwe(cwe, Double.parseDouble(temp[1])));
            }
        }

        return cweSpecificScoredSrms;
    }

    private LinkedHashMap<String, SrmDefinition> getOptimizedSrmMethodInfoFrom(SrmDatasetReader oldSrmDatasetReader) {
        val optimizedSrmMethodInfoMap = new LinkedHashMap<String, SrmDefinition>();
        for (Method oldSrmMethodInfo : oldSrmDatasetReader.getSrmDataset().values()) {
            // Split the string at the dot
            String[] parts = oldSrmMethodInfo.getName().split("\\.");

            // Extract className and methodName
            String className = String.join(".", java.util.Arrays.copyOfRange(parts, 0, parts.length - 1));
            String methodName = parts[parts.length - 1];

            val methodSig = className + ": " + oldSrmMethodInfo.getReturnType() + " " +
                    methodName + "(" + String.join(",", oldSrmMethodInfo.getParameters()) +
                    ")";
            val taintSpecificScoredSrms = getTaintSpecificScoredFrom(oldSrmMethodInfo.getSrm());
            val cweSpecificScoredSrms = getCweSpecificScoredFrom(oldSrmMethodInfo.getCwe());

            if (cweSpecificScoredSrms == null) {
                continue;
            }

            if (taintSpecificScoredSrms.isEmpty() || cweSpecificScoredSrms.isEmpty()) {
                continue;
            }

            val definition = SrmDefinition.methodSignature(methodSig, SIGNATURE_NOTATION);
            taintSpecificScoredSrms.forEach(definition::addRole);
            cweSpecificScoredSrms.forEach(definition::addCwe);
            optimizedSrmMethodInfoMap.put(methodSig, definition);
        }

        return optimizedSrmMethodInfoMap;
    }
}
