# About this build

This documentation was built on **2026-12-15 17:06 UTC** from commit badf410 on branch main, for **enlace_auth 0.1.92** (from pyproject.toml).

#### WARNING
The documentation and the package may be misaligned:

- The documented version (0.1.92) is behind the latest release on PyPI (0.1.93): `pip install enlace_auth` gives newer code than these docs describe.

## Source

|                     |                                          |
|---------------------|------------------------------------------|
| Commit              | badf410cedde43ba43f591c6f2d078d5b5bec2ad |
| Branch              | main                                     |
| Tags at this commit | none                                     |
| Working tree        | clean                                    |
| Remote              | https://github.com/i2mint/enlace_auth    |

## Continuous integration

|              |                                                                               |
|--------------|-------------------------------------------------------------------------------|
| Repository   | i2mint/enlace_auth                                                            |
| Run          | 49596817176                                                                   |
| Ref          | refs/heads/main                                                               |
| Event commit | badf410cedde43ba43f591c6f2d078d5b5bec2ad (in the history of the built commit) |

## Tools

|          |         |
|----------|---------|
| epythet  | 0.2.26  |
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

Latest release: 0.1.93, newer than the documented version (0.1.92).

## Reproduce

```bash
git clone https://github.com/i2mint/enlace_auth && cd enlace_auth
git checkout badf410cedde43ba43f591c6f2d078d5b5bec2ad
pip install "epythet==0.2.26"
epythet quickstart . --ignore tests/ scrap/ examples/
```

The same data, for machines: build_info.json (schema version 1).
