package de.upb.ra;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.databind.ObjectMapper;
import de.upb.ra.core.srm.SrmCatalog;
import de.upb.ra.data.outpuModel.InvokedSrmInfo;
import de.upb.ra.metrics.*;
import de.upb.ra.securityCriticalityAssessmentModel.LowLevelMeasure;
import de.upb.ra.securityCriticalityAssessmentModel.CAMS;
import de.upb.ra.securityCriticalityAssessmentModel.SecurityCharacteristics;
import de.upb.ra.securityCriticalityAssessmentModel.WeaknessCategory;
import lombok.extern.slf4j.Slf4j;
import lombok.val;

import java.io.File;
import java.io.IOException;
import java.util.*;

@Slf4j
public class SCLCalculator {
    private final CAMSConfiguration config;

    public SCLCalculator(CAMSConfiguration secumetricsConfiguration) {
        this.config = secumetricsConfiguration;
    }

    // method id -> human readable signature from the front end (used for the xlsx report)
    private final Map<String, String> methodDisplaySignatures = new HashMap<>();

    /**
     * Computes WiSeM for every method the front end reports. Only front end facts and the SRM catalog are used,
     * so this works for any language and analysis framework.
     */
    public SCISForAllMethodsInApp computeWiSeM(SrmCatalog srmCatalog) {
        val sclForAllMethodsInApp = new SCISForAllMethodsInApp(); // Complete methods in the app

        for (val appUnit : config.getFrontend().getApplicationUnits()) {
            if (config.getRootPackage() != null && !appUnit.getName().startsWith(config.getRootPackage())) {
                continue;
            }

            val sclForAClass = new SecurityCriticalityForAClass(appUnit.getName()); // all methods in a class

            for (val method : appUnit.getMethods()) {
                // Weakness Category to its associated invoked SRM in the current method
                HashMap<String, List<WiSeM>> categoryToInvokedSrmMap = new HashMap<>();
                // Details of every SRM call site in the current method (only for the output files)
                List<InvokedSrmInfo> invokedSrmInfos = new ArrayList<>();

                // SRMs that are annotations on the method itself (e.g. @ResponseBody): counted once per method
                if (!srmCatalog.getMethodAnnotationSrms().isEmpty()) {
                    val methodAnnotations = method.getMethodAnnotations();

                    for (val annotationSrm : srmCatalog.getMethodAnnotationSrms()) {
                        if (methodAnnotations.contains(annotationSrm.definition().getPattern())) {
                            addInvokedSrm(categoryToInvokedSrmMap, invokedSrmInfos, annotationSrm.wiSeM(), method.getFirstSourceLine(), 1);
                        }
                    }
                }

                // SRMs that are annotations on parameters (e.g. @RequestParam): one entry for every annotated parameter
                if (!srmCatalog.getParameterAnnotationSrms().isEmpty()) {
                    val parameterAnnotations = method.getParameterAnnotations();

                    for (val annotationSrm : srmCatalog.getParameterAnnotationSrms()) {
                        int count = Collections.frequency(parameterAnnotations, annotationSrm.definition().getPattern());

                        if (count > 0) {
                            addInvokedSrm(categoryToInvokedSrmMap, invokedSrmInfos, annotationSrm.wiSeM(), method.getFirstSourceLine(), count);
                        }
                    }
                }

                // SRMs that are imports (e.g. Python "import pickle"): once for every matching import
                if (!srmCatalog.getImportSrms().isEmpty()) {
                    for (val importFact : method.getImports()) {
                        for (val importSrm : srmCatalog.getImportSrms()) {
                            val pattern = importSrm.definition().getPattern();
                            if (importFact.name().equals(pattern) || importFact.name().startsWith(pattern + ".")) {
                                addInvokedSrm(categoryToInvokedSrmMap, invokedSrmInfos, importSrm.wiSeM(), importFact.lineNumber(), 1);
                            }
                        }
                    }
                }

                // SRMs that are called in the method
                for (val callSite : method.getCallSites()) {
                    val matchedSrm = srmCatalog.matchCallSite(callSite);
                    if (matchedSrm != null) {
                        addInvokedSrm(categoryToInvokedSrmMap, invokedSrmInfos, matchedSrm, callSite.lineNumber(), 1);
                    }
                }

                val methodName = method.getMethodId();
                methodDisplaySignatures.put(methodName, method.getDisplaySignature());
                SCISForAMethod sclForAMethod = new SCISForAMethod(
                        methodName,
                        getCAMS(categoryToInvokedSrmMap)
                );
                invokedSrmInfos.sort(Comparator.comparingInt(InvokedSrmInfo::getLineNumber)
                        .thenComparing(InvokedSrmInfo::getSrmSignature));
                sclForAMethod.setInvokedSrms(invokedSrmInfos);
                sclForAClass.add(sclForAMethod);
            }

            if (sclForAClass.getSclForAllMethods().size() > 0) {
                sclForAllMethodsInApp.add(sclForAClass);
            }
        }

        return sclForAllMethodsInApp;
    }

    /**
     * Human readable signature of a method, as given by the front end.
     */
    public String getDisplaySignature(String methodId) {
        return methodDisplaySignatures.get(methodId);
    }

    private MultiCweCategoryRule categoryRule() {
        return config.getMultiCweCategoryRule() == null ? MultiCweCategoryRule.FIRST : config.getMultiCweCategoryRule();
    }

    /**
     * Adds an SRM found in the method {@code count} times to its weakness category and to the output details.
     */
    private void addInvokedSrm(Map<String, List<WiSeM>> categoryToInvokedSrmMap,
                               List<InvokedSrmInfo> invokedSrmInfos,
                               WiSeM srm,
                               int lineNumber,
                               int count) {
        // Get the weakness category key once and reuse it
        String category = categoryRule().categoryOf(srm, config.getCweToWeaknessCategoryMap());

        categoryToInvokedSrmMap.putIfAbsent(category, new ArrayList<>());
        for (int i = 0; i < count; i++) {
            categoryToInvokedSrmMap.get(category).add(srm);
            invokedSrmInfos.add(toInvokedSrmInfo(srm, lineNumber, category));
        }
    }

    private InvokedSrmInfo toInvokedSrmInfo(WiSeM srm, int lineNumber, String weaknessCategory) {
        val roles = srm.getTaintSpecificScoredSrms().stream()
                .map(role -> role.getTaintSpecificSrm().getSrmCategory())
                .distinct()
                .sorted()
                .toList();

        val cwes = srm.getCweSpecificScoredSrms().stream()
                .map(cwe -> cwe.getCweSpecificSrm().getCweName())
                .distinct()
                .sorted()
                .toList();

        return new InvokedSrmInfo(srm.getInvokedMethodSignature(), lineNumber, roles, cwes, weaknessCategory);
    }

    private CAMS getCAMS(Map<String, List<WiSeM>> categoryToInvokedSrmMap) {
        val weaknessCategories = new HashMap<String, WeaknessCategory>();

        for (val categoryToInvokedSrm : categoryToInvokedSrmMap.entrySet()) {
            val lowLevelMeasure = new LowLevelMeasure(categoryToInvokedSrm.getValue());
            val weaknessCategory = new WeaknessCategory(categoryToInvokedSrm.getKey(), lowLevelMeasure, config.getImpactScoreMap().get(categoryToInvokedSrm.getKey()));
            weaknessCategories.put(categoryToInvokedSrm.getKey(), weaknessCategory);
        }

        val securityCharacteristics = new SecurityCharacteristics(weaknessCategories, config.getWeaknessCategories(), config.getImpactScoreMap());
        return new CAMS(securityCharacteristics);
    }

    /**
     * Only used when writing scl_with_only_base.json.
     * The impact score table and the category names are shared by all methods (one object from the config),
     * so they are written once at the top of the file and not again in every method.
     * The computation still uses them for every method as before.
     */
    @JsonIgnoreProperties({"weaknessCategoriesName", "weaknessCategoriesImpactScore"})
    private abstract static class SecurityCharacteristicsOutputMixIn {
    }

    public void writeWiSeMsToFile(SCISForAllMethodsInApp sclForAllMethods, String fileName) {
        ObjectMapper objectMapper = new ObjectMapper();
        objectMapper.addMixIn(SecurityCharacteristics.class, SecurityCharacteristicsOutputMixIn.class);

        val output = new LinkedHashMap<String, Object>();
        output.put("weaknessCategoriesName", config.getWeaknessCategories());
        output.put("weaknessCategoriesImpactScore", config.getImpactScoreMap());
        output.put("globalMinSCIS", sclForAllMethods.getGlobalMinSCIS());
        output.put("globalMaxSCIS", sclForAllMethods.getGlobalMaxSCIS());

        // Only methods that invoke at least one SRM. Methods without SRMs have only zero values and are
        // still listed (with SCIS 0) in scis_observation_incl_zeros.yml. Classes left without methods are skipped.
        val classes = new ArrayList<Map<String, Object>>();
        for (val sclForAClass : sclForAllMethods.getSclForAllClasses()) {
            val methodsWithSrms = sclForAClass.getSclForAllMethods().stream()
                    .filter(method -> !method.getCAMS().getSecurityCharacteristics().getWeaknessCategories().isEmpty())
                    .toList();

            if (methodsWithSrms.isEmpty()) {
                continue;
            }

            val classOutput = new LinkedHashMap<String, Object>();
            classOutput.put("clazz", sclForAClass.getClazz());
            classOutput.put("sclForAllMethods", methodsWithSrms);
            classOutput.put("classLevelMinSCl", sclForAClass.getClassLevelMinSCl());
            classOutput.put("classLevelMaxSCl", sclForAClass.getClassLevelMaxSCl());
            classes.add(classOutput);
        }
        output.put("sclForAllClasses", classes);

        try {
            // Write object to JSON file
            val file = new File(config.getOutputRootDirectory(), fileName);
            objectMapper.writeValue(file, output);
            log.info("Object has been written to the file: " + file);
        } catch (IOException e) {
            e.printStackTrace();
        }
    }
}
