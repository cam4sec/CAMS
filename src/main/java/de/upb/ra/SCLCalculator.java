package de.upb.ra;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.databind.ObjectMapper;
import de.upb.ra.data.outpuModel.InvokedSrmInfo;
import de.upb.ra.metrics.*;
import de.upb.ra.securityCriticalityAssessmentModel.LowLevelMeasure;
import de.upb.ra.securityCriticalityAssessmentModel.CAMS;
import de.upb.ra.securityCriticalityAssessmentModel.SecurityCharacteristics;
import de.upb.ra.securityCriticalityAssessmentModel.WeaknessCategory;
import lombok.extern.slf4j.Slf4j;
import lombok.val;
import soot.SootMethod;
import soot.tagkit.AnnotationTag;
import soot.tagkit.Tag;
import soot.tagkit.VisibilityAnnotationTag;
import soot.tagkit.VisibilityParameterAnnotationTag;

import java.io.File;
import java.io.IOException;
import java.util.*;

@Slf4j
public class SCLCalculator {
    private final CAMSConfiguration config;

    public SCLCalculator(CAMSConfiguration secumetricsConfiguration) {
        this.config = secumetricsConfiguration;
    }

    private WiSeM getMatchedSrm(Map<Integer, Map<String, WiSeM>> srms, String methodSig) {
        int index = 1;

        for (int i = index; i <= srms.size(); i++) {
            if (srms.get(i).containsKey(methodSig)) {
                return srms.get(i).get(methodSig);
            }
        }

        return null;
    }

    private static boolean hasResponseBody(SootMethod method) {
        for (Tag tag : method.getTags()) {
            if (tag instanceof VisibilityAnnotationTag vat) {
                for (AnnotationTag at : vat.getAnnotations()) {
                    if (at.getType().equals(AnnotationSrms.RESPONSE_BODY_ANNOTATION_TYPE)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /**
     * Number of parameters of the method that have the Spring @RequestParam annotation.
     */
    private static int countRequestParams(SootMethod method) {
        int count = 0;
        for (Tag tag : method.getTags()) {
            if (tag instanceof VisibilityParameterAnnotationTag paramTag) {
                for (VisibilityAnnotationTag paramAnnotations : paramTag.getVisibilityAnnotations()) {
                    if (paramAnnotations == null || paramAnnotations.getAnnotations() == null) {
                        continue;
                    }
                    for (AnnotationTag at : paramAnnotations.getAnnotations()) {
                        if (at.getType().equals(AnnotationSrms.REQUEST_PARAM_ANNOTATION_TYPE)) {
                            count++;
                        }
                    }
                }
            }
        }
        return count;
    }

    public SCISForAllMethodsInApp computeWiSeM(Map<Integer, Map<String, WiSeM>> srms) {
        val sclForAllMethodsInApp = new SCISForAllMethodsInApp(); // Complete methods in the app

        for (val appClass : config.getJimpleProvider().getAllApplicationClasses()) {
            if (config.getRootPackage() != null && !appClass.getName().startsWith(config.getRootPackage())) {
                continue;
            }

            val sclForAClass = new SecurityCriticalityForAClass(appClass.getName()); // all methods in a class

            for (val classMethod : new ArrayList<>(appClass.getMethods())) {
                // Weakness Category to its associated invoked SRM in the current method
                HashMap<String, List<WiSeM>> categoryToInvokedSrmMap = new HashMap<>();
                // Details of every SRM call site in the current method (only for the output files)
                List<InvokedSrmInfo> invokedSrmInfos = new ArrayList<>();

                // @ResponseBody sink (annotation on the method)
                if (!config.isIgnoreDefaultAnnotationSrms() && hasResponseBody(classMethod)) {
                    if (config.getCweToWeaknessCategoryMap().containsKey(AnnotationSrms.RESPONSE_BODY_CWE)) {

                        val srm = AnnotationSrms.responseBodySink(config.getCweWeightsMap());

                        val category = config.getCweToWeaknessCategoryMap().get(AnnotationSrms.RESPONSE_BODY_CWE);
                        categoryToInvokedSrmMap.putIfAbsent(category, new ArrayList<>());
                        categoryToInvokedSrmMap.get(category).add(srm);
                        invokedSrmInfos.add(toInvokedSrmInfo(srm, getFirstSourceLine(classMethod), category));
                    }

                }

                // @RequestParam source: one entry for every annotated parameter
                if (!config.isIgnoreDefaultAnnotationSrms() && config.getCweToWeaknessCategoryMap().containsKey(AnnotationSrms.REQUEST_PARAM_CWE)) {
                    int requestParamCount = countRequestParams(classMethod);

                    if (requestParamCount > 0) {
                        val srm = AnnotationSrms.requestParamSource(config.getCweWeightsMap());
                        val category = config.getCweToWeaknessCategoryMap().get(AnnotationSrms.REQUEST_PARAM_CWE);
                        val line = getFirstSourceLine(classMethod);

                        categoryToInvokedSrmMap.putIfAbsent(category, new ArrayList<>());
                        for (int i = 0; i < requestParamCount; i++) {
                            categoryToInvokedSrmMap.get(category).add(srm);
                            invokedSrmInfos.add(toInvokedSrmInfo(srm, line, category));
                        }
                    }
                }

                for (val invokedMethod : config.getJimpleProvider().getAllInvokedMethodSignature(appClass.getName(), classMethod.getSignature())) {
                    val sig = invokedMethod.getInvokedMethodSignature().replaceFirst("^<", "").replaceFirst(">$", "");

                    val matchedSrm = getMatchedSrm(srms, sig);
                    if (matchedSrm != null) {
                        // Get the weakness category key once and reuse it
                        String category = matchedSrm.getWeaknessCategoryForTheCwe(config.getCweToWeaknessCategoryMap());

                        categoryToInvokedSrmMap.putIfAbsent(category, new ArrayList<>());
                        categoryToInvokedSrmMap.get(category).add(matchedSrm);
                        invokedSrmInfos.add(toInvokedSrmInfo(matchedSrm, invokedMethod.getLineNumber(), category));
                    }
                }

                val methodName = classMethod.getSignature().replaceFirst("^<", "").replaceFirst(">$", "");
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
     * The @ResponseBody sink is an annotation, so it has no call site.
     * We report the first source line of the method body instead (-1 if the bytecode has no line info).
     */
    private static int getFirstSourceLine(SootMethod method) {
        try {
            if (!method.isConcrete()) {
                return -1;
            }
            int firstLine = Integer.MAX_VALUE;
            for (val unit : method.retrieveActiveBody().getUnits()) {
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
