# Weakness categories for Python

`weakness_categories_python.yml` assigns every CWE of the Python SRMs to one weakness category.
The first 7 categories are the TOSEM categories with all their CWEs. The other 9 are new for Python.

The CWE weights (NVD) and the CIA impact scores (MITRE CWE, AHP) are computed once with
`cams-weights-computations` and stored in `out/`. CAMS reads
`out/complete_weakness_categories_info.json` (set it as `weaknessCategoriesInfoPath` in the config).

## Compute the weights (needs internet and the NVD API key in cams-weights-computations/deploy/secrets.env)

```
cd cams_repo/cams-weights-computations
source .venv/bin/activate
python app.py -w ../CAMS/weakness-categories/python/weakness_categories_python.yml -o ../CAMS/weakness-categories/python/out
```
