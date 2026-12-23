# About this build

This documentation was built on **2026-12-23 19:33 UTC** from commit cef281d on branch main, for **enlace_auth 0.1.133** (from pyproject.toml).

#### WARNING
The documentation and the package may be misaligned:

- The documented version (0.1.133) is behind the latest release on PyPI (0.1.134): `pip install enlace_auth` gives newer code than these docs describe.

## Source

|                     |                                          |
|---------------------|------------------------------------------|
| Commit              | cef281d00ad6cb05b7bfb120e9385aaeca2a5f77 |
| Branch              | main                                     |
| Tags at this commit | none                                     |
| Working tree        | clean                                    |
| Remote              | https://github.com/i2mint/enlace_auth    |

## Continuous integration

|              |                                                                               |
|--------------|-------------------------------------------------------------------------------|
| Repository   | i2mint/enlace_auth                                                            |
| Run          | 51418493400                                                                   |
| Ref          | refs/heads/main                                                               |
| Event commit | cef281d00ad6cb05b7bfb120e9385aaeca2a5f77 (in the history of the built commit) |

## Tools

|          |         |
|----------|---------|
| epythet  | 0.2.32  |
| Sphinx   | 9.1.1   |
| docutils | 0.22.4  |
| Python   | 3.12.16 |

## Configuration as resolved

|               |                                         |
|---------------|-----------------------------------------|
| theme         | auto (Sphinx theme pydata_sphinx_theme) |
| accent        | #0e599d                                 |
| api_generator | autosummary                             |
| ignore        | tests/, scrap/, examples/               |
| agent_outputs | true                                    |
| aggregates    | md                                      |
| ai_artifacts  | true                                    |

## Package on PyPI

Latest release: 0.1.134, newer than the documented version (0.1.133).

## Reproduce

```bash
git clone https://github.com/i2mint/enlace_auth && cd enlace_auth
git checkout cef281d00ad6cb05b7bfb120e9385aaeca2a5f77
pip install "epythet==0.2.32"
epythet quickstart . --ignore tests/ scrap/ examples/
```

The same data, for machines: build_info.json (schema version 1).
