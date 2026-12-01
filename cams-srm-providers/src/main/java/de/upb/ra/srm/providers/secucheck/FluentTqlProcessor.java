package de.upb.ra.srm.providers.secucheck;

import de.fraunhofer.iem.secucheck.FluentTQLClassLoader.ErrorModel;
import de.fraunhofer.iem.secucheck.FluentTQLClassLoader.JarClassLoaderUtils;
import de.fraunhofer.iem.secucheck.InternalFluentTQL.dsl.CWE;
import de.fraunhofer.iem.secucheck.InternalFluentTQL.dsl.MethodSet;
import de.fraunhofer.iem.secucheck.InternalFluentTQL.dsl.QueriesSet;
import de.fraunhofer.iem.secucheck.InternalFluentTQL.dsl.ReportMessage;
import de.fraunhofer.iem.secucheck.InternalFluentTQL.dsl.exception.DuplicateTaintFlowQueryIDException;
import de.fraunhofer.iem.secucheck.InternalFluentTQL.fluentInterface.MethodPackage.Method;
import de.fraunhofer.iem.secucheck.InternalFluentTQL.fluentInterface.Query.TaintFlowQuery;
import de.fraunhofer.iem.secucheck.InternalFluentTQL.fluentInterface.SpecificationInterface.FluentTQLUserInterface;
import de.fraunhofer.iem.secucheck.InternalFluentTQL.fluentInterface.TaintFlowPackage.FlowParticipant;
import de.fraunhofer.iem.secucheck.JarUtility;
import de.fraunhofer.iem.secucheck.FluentTQLClassLoader.Errors;
import de.upb.ra.api.srm.ScoredCwe;
import de.upb.ra.api.srm.ScoredRole;
import de.upb.ra.api.srm.SrmDefinition;
import de.upb.ra.api.srm.SrmLoadContext;
import de.upb.ra.api.srm.SrmRole;
import lombok.Getter;
import lombok.extern.slf4j.Slf4j;
import lombok.val;

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.text.SimpleDateFormat;
import java.util.*;

/**
 * Loads the given fluentTql specification and translates its SRMs into the CAMS SRM format ({@link SrmDefinition}).
 * Every FluentTQL SRM is a method signature in the Soot notation.
 *
 * @author Ranjith K
 */
@Slf4j
public class FluentTqlProcessor {
    /**
     * HashMap, contains the FluentTQL specification file name and its corresponding FluentTQLUserInterface object.
     */
    private final HashMap<String, FluentTQLUserInterface> fluentTQLSpecs = new HashMap<>();

    // FluentTQL method signatures are written like Soot signatures without angle brackets
    public static final String SIGNATURE_NOTATION = "soot";

    private SrmLoadContext context;

    @Getter
    private final LinkedHashMap<String, SrmDefinition> optimizedSrmMethodInfoMap = new LinkedHashMap<>();

    public boolean processFluentTQLSpecificationsPath(String specPath, SrmLoadContext context) {
        this.context = context;

        if (specPath == null || "".equals(specPath)) {
            log.error("FluentTQL Specification's path is invalid.");
            //isFirstPageDone = false;
            return false;
        }

        File file = new File(specPath);

        if (file.exists()) {
            if (file.isDirectory()) {
                File out = new File(file.getAbsolutePath() + System.getProperty("file.separator") + "fluentTQLTemp");

                File[] files = JarUtility.extractJar(file, out);

                if (files.length == 0) {
                    log.error("Given Path does not have any Jar files.\n" +
                                    "FluentTQL scans upto:\n" +
                                    "Max sub-directories in current dir = 20\n" +
                                    "Max depth of sub-directories = 20");
                    //isFirstPageDone = false;
                    JarUtility.deleteDir(out);
                    return false;
                }

                JarClassLoaderUtils jarClassLoaderUtils = new JarClassLoaderUtils();

                try {
                    fluentTQLSpecs.putAll(jarClassLoaderUtils.loadAppAndGetFluentTQLSpecification(out.getAbsolutePath()));
                } catch (DuplicateTaintFlowQueryIDException e) {
                    log.error(e.getMessage());
                    JarUtility.deleteDir(out);
                    return false;
                }

                JarUtility.deleteDir(out);

                createErrorText(jarClassLoaderUtils.getErrorModel(), out.getAbsolutePath());

                if (fluentTQLSpecs.size() > 0) {
                    storeCompleteTaintFlowQueries();
                    return true;
                } else {
                    log.warn("No FluentTQL specifications present in the given path.");
                    return false;
                }
            } else {
                log.error("Given FluentTQL Specification's path is not a directory. \nPlease give valid directory name.");
                return false;
            }
        } else {
            log.error("Given FluentTQL Specification's path does not exist.");
            return false;
        }
    }

    private List<ScoredCwe> getCweSpecificScoredSrms(Set<String> cwes) {
        List<ScoredCwe> scoredCwes = new ArrayList<>();

        for (val cwe : cwes) {
            val processedCwe = cwe
                    .toUpperCase()
                    .replace("-", "")
                    .replace("CWE", "CWE-");

            if (!context.isKnownCwe(processedCwe)) {
                continue;
            }

            // Note: the CWE name is kept as written in the specification (the weight is looked up with this name)
            scoredCwes.add(new ScoredCwe(cwe, 1.0));
        }

        return scoredCwes;
    }

    private void processMethod(Method method, String taintSpecificSrm, ReportMessage reportedMessage) {
        ScoredRole taintSpecificSrmWithScore = new ScoredRole(SrmRole.valueOf(taintSpecificSrm.toUpperCase()), 1.0);

        //TODO: Handle Source methods here because sources' CWE is custom ATTACK_SURFACE which is not yet supported in new model
        val cwes = getCweSpecificScoredSrms(method.getAssociatedCwes());

        if (cwes.isEmpty() && reportedMessage == null) {
            // CWE is not known since reportedMessage is null and could not find cwe info in method.
            return;
        }

        if (reportedMessage != null && (cwes.isEmpty() || !taintSpecificSrm.equalsIgnoreCase("SOURCE"))) {
            val reportedCwe = reportedMessage.getCwe().name()
                    .toUpperCase()
                    .replace("-", "")
                    .replace("CWE", "CWE-");

            if (context.isKnownCwe(reportedCwe)) {
                val cweInReportedMessage = new ScoredCwe(reportedCwe, 1.0);

                cwes.add(cweInReportedMessage);
            } else if (cwes.isEmpty()){
                // Still could not find the CWE that is present in our current weakness category.
                //TODO: Handle unknown CWEs
                return;
            }
        }

        if (optimizedSrmMethodInfoMap.containsKey(method.getSignature())) {
            // Same SRM used in another flow: add the new role and CWEs to it
            val definition = optimizedSrmMethodInfoMap.get(method.getSignature());
            definition.addRole(taintSpecificSrmWithScore);
            cwes.forEach(definition::addCwe);
        } else {
            val definition = SrmDefinition.methodSignature(method.getSignature(), SIGNATURE_NOTATION);
            definition.addRole(taintSpecificSrmWithScore);
            cwes.forEach(definition::addCwe);
            optimizedSrmMethodInfoMap.put(method.getSignature(), definition);
        }
    }

    private void processFlowParticipant(FlowParticipant flowParticipant, String taintSpecificSrm, ReportMessage reportedMessage) {
        if (flowParticipant instanceof Method) {
            processMethod((Method) flowParticipant, taintSpecificSrm, reportedMessage);
        } else if (flowParticipant instanceof MethodSet) {
            for (val method : ((MethodSet) flowParticipant).getMethods()) {
                processMethod(method, taintSpecificSrm, reportedMessage);
            }
        }
    }

    private void processTFQuery(TaintFlowQuery taintFlowQuery) {
        for (val taintFlow : taintFlowQuery.getTaintFlows()) {
            processFlowParticipant(taintFlow.getFrom(), "source", new ReportMessage("This is source", CWE.ATTACK_SURFACE));
            processFlowParticipant(taintFlow.getTo(), "sink", taintFlowQuery.getReportMessage());

            for (val sanitizer : taintFlow.getNotThrough()) {
                processFlowParticipant(sanitizer, "sanitizer", taintFlowQuery.getReportMessage());
            }

            for (val requiredPropagator : taintFlow.getThrough()) {
                processFlowParticipant(requiredPropagator, "propagator", taintFlowQuery.getReportMessage());
            }
        }
    }

    private void storeCompleteTaintFlowQueries() {
        for (val fluentInterface : fluentTQLSpecs.values()) {
            for (val spec : fluentInterface.getFluentTQLSpecification()) {
                if (spec instanceof TaintFlowQuery) {
                    processTFQuery((TaintFlowQuery) spec);
                } else if (spec instanceof QueriesSet) {
                    val queriesSet = (QueriesSet) spec;
                    for (val tfQuery : queriesSet.getTaintFlowQueries()) {
                        processTFQuery(tfQuery);
                    }
                }
            }
        }
    }

    /**
     * This method creates a FluentTQLError.txt with the errors found while processing the FluentTQL specifications
     *
     * @param errors Errors
     */
    private static void createErrorText(Errors errors, String outRootDir) {
        if (errors.getErrors().size() > 0) {
            File file = new File(outRootDir + System.getProperty("file.separator") + "FluentTQLError.txt");

            try {
                if (file.exists()) {
                    file.delete();
                    file.createNewFile();
                }

                BufferedWriter bufferedWriter = new BufferedWriter(new FileWriter(file));

                bufferedWriter.write("FluentTQL:     " + new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(new Date()) + "\n");

                for (ErrorModel errorModel : errors.getErrors()) {
                    bufferedWriter.append(errorModel.toString());
                }

                bufferedWriter.close();
            } catch (IOException e) {
                log.warn(e.getMessage());
            }
            log.warn("There some errors while processing some specifications. Please check the below file for more details.\n" +
                    file.getAbsolutePath());
        }
    }
}
