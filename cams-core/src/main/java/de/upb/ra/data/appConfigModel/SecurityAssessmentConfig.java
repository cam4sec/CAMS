package de.upb.ra.data.appConfigModel;

import lombok.Data;

import java.util.List;

@Data
public class SecurityAssessmentConfig {
    private String weaknessCategoriesInfoPath;
    private SrmSources srmSources;
    private CIAWeights ciaWeights;
    private RoleRanks roleRanks;
    private List<String> criticalityLevels;
    // Optional, default true: use the role weight W_t in WiSeM (TOSEM formula). False leaves it out.
    private Boolean useRoleWeights;
    // Optional, default FIRST: which weakness category an SRM with several CWEs is counted in.
    // FIRST = category of the first CWE (behaviour of the TOSEM implementation), HIGHEST_WEIGHT = category of the CWE with the highest weight.
    private String multiCweCategory;
    // Optional, default empty: SRMs with these precisions are left out (EXACT, MEMBER_WILDCARD, PARTIAL_RECEIVER,
    // NAME_ONLY, BUILTIN_CONDITIONAL). They are listed in additional_info.json under excludedSrms.
    private List<String> excludedSrmPrecisions;
}
