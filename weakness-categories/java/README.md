# Weakness categories for Java (srm-collector)

`weakness_categories_java.yml` assigns every CWE of the Java SRMs of `../../../srm-collector/java/out/cams_srms.json`
to one weakness category. There are 18 categories:
* the 7 TOSEM categories with all their CWEs, plus new CWEs where they fit
* 9 categories with the same names as for Python
* 2 new ones for Java: `concurrency` and `code_quality`

The categories were chosen by hand.

The TOSEM experiments keep their own file (`cams_config/.../weakness_categories_info.json`); this one is separate.

The CWE weights (NVD) and the CIA impact scores (MITRE CWE, AHP) are computed once with
`cams-weights-computations` and stored in `out/`. CAMS reads `out/complete_weakness_categories_info.json`
(set it as `weaknessCategoriesInfoPath` in the config).

## Compute the weights (needs internet and the NVD API key in cams-weights-computations/deploy/secrets.env)

```
cd cams_repo/cams-weights-computations
source .venv/bin/activate
python app.py -w ../CAMS/weakness-categories/java/weakness_categories_java.yml -o ../CAMS/weakness-categories/java/out
```
